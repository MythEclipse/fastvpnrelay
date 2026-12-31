use std::collections::BTreeMap;
use std::time::Duration;

use laravel::auth::Authenticated;
use laravel::prelude::*;
use serde_json::{Value, json};

use crate::models::{RelayKey, RelayUsage, User};
use crate::policies::AdminPolicy;
use crate::proxy::db_sync;

const MAX_HEAT_TIMESTAMPS: usize = 2000;
const MAX_RECENT_REQUESTS: usize = 50;
const MAX_HOSTS: usize = 50;

#[derive(Default)]
struct Aggregated {
    requests: u64,
    allowed: u64,
    denied: u64,
    bytes_in: u64,
    bytes_out: u64,
    last_used: String,
}

impl Aggregated {
    fn record(&mut self, allowed: bool, bytes_in: u64, bytes_out: u64, ts: &str) {
        self.requests += 1;
        if allowed {
            self.allowed += 1;
        } else {
            self.denied += 1;
        }
        self.bytes_in += bytes_in;
        self.bytes_out += bytes_out;
        if self.last_used.is_empty() || ts > self.last_used.as_str() {
            self.last_used = ts.to_owned();
        }
    }
}

#[derive(Default)]
struct Bucket {
    requests: u64,
    allowed: u64,
    denied: u64,
    bytes_in: u64,
    bytes_out: u64,
}

pub async fn stats(Authenticated(user): Authenticated<User>, request: Request) -> laravel::Result<Json<Value>> {
    if !AdminPolicy::view_panel(&user) {
        return Err(laravel::abort(403));
    }

    let period = request
        .uri()
        .query()
        .and_then(|q| {
            q.split('&').find_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                (k == "period").then_some(v)
            })
        })
        .unwrap_or("24h")
        .to_ascii_lowercase();
    let period = match period.as_str() {
        "today" | "24h" | "7d" | "30d" | "all" => period.as_str(),
        _ => "24h",
    };

    let now_iso = laravel::now().to_string();
    let now_secs = parse_iso_epoch_secs(&now_iso).unwrap_or(0);
    let cutoff_secs: Option<i64> = match period {
        "today" => Some(now_secs - (now_secs.rem_euclid(86_400))),
        "24h" => Some(now_secs - 86_400),
        "7d" => Some(now_secs - 7 * 86_400),
        "30d" => Some(now_secs - 30 * 86_400),
        _ => None,
    };
    let use_hourly = matches!(period, "today" | "24h");

    let rows = RelayUsage::query().latest(RelayUsage::created_at).get().await?;
    let active_keys = RelayKey::query().filter(RelayKey::enabled.eq(true)).count().await?;

    let mut total_requests: u64 = 0;
    let mut allowed_requests: u64 = 0;
    let mut denied_requests: u64 = 0;
    let mut bytes_in_total: u64 = 0;
    let mut bytes_out_total: u64 = 0;

    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_key: BTreeMap<String, Aggregated> = BTreeMap::new();
    let mut by_host: BTreeMap<String, Aggregated> = BTreeMap::new();
    let mut errors: BTreeMap<String, u64> = BTreeMap::new();
    let mut heat_timestamps: Vec<String> = Vec::new();
    let mut recent_requests: Vec<Value> = Vec::new();

    for row in rows {
        let ts = row.created_at.to_string();
        if let Some(cutoff) = cutoff_secs
            && let Some(row_secs) = parse_iso_epoch_secs(&ts)
            && row_secs < cutoff
        {
            continue;
        }

        let b_in = row.bytes_in.max(0) as u64;
        let b_out = row.bytes_out.max(0) as u64;

        total_requests += 1;
        if row.allowed {
            allowed_requests += 1;
        } else {
            denied_requests += 1;
            let reason = row.reason.as_deref().unwrap_or("denied").to_owned();
            *errors.entry(reason).or_insert(0) += 1;
        }
        bytes_in_total += b_in;
        bytes_out_total += b_out;

        let bucket_label = if use_hourly {
            hour_bucket_label(&ts)
        } else {
            day_bucket_label(&ts)
        };
        let bucket = buckets.entry(bucket_label).or_default();
        bucket.requests += 1;
        if row.allowed {
            bucket.allowed += 1;
        } else {
            bucket.denied += 1;
        }
        bucket.bytes_in += b_in;
        bucket.bytes_out += b_out;

        by_key
            .entry(row.key_name.clone())
            .or_default()
            .record(row.allowed, b_in, b_out, &ts);
        by_host
            .entry(row.host.clone())
            .or_default()
            .record(row.allowed, b_in, b_out, &ts);

        if heat_timestamps.len() < MAX_HEAT_TIMESTAMPS {
            heat_timestamps.push(ts.clone());
        }

        if recent_requests.len() < MAX_RECENT_REQUESTS {
            recent_requests.push(json!({
                "id": row.id,
                "keyName": row.key_name,
                "method": row.method,
                "host": row.host,
                "port": row.port,
                "allowed": row.allowed,
                "reason": row.reason,
                "bytesIn": b_in,
                "bytesOut": b_out,
                "createdAt": ts,
            }));
        }
    }

    let mut series: Vec<Value> = Vec::with_capacity(buckets.len());
    let mut trend_requests: Vec<u64> = Vec::with_capacity(buckets.len());
    let mut trend_bytes_in: Vec<u64> = Vec::with_capacity(buckets.len());
    let mut trend_bytes_out: Vec<u64> = Vec::with_capacity(buckets.len());
    let mut trend_allowed: Vec<u64> = Vec::with_capacity(buckets.len());
    let mut trend_denied: Vec<u64> = Vec::with_capacity(buckets.len());

    for (label, b) in buckets {
        trend_requests.push(b.requests);
        trend_bytes_in.push(b.bytes_in);
        trend_bytes_out.push(b.bytes_out);
        trend_allowed.push(b.allowed);
        trend_denied.push(b.denied);
        series.push(json!({
            "label": label,
            "requests": b.requests,
            "allowed": b.allowed,
            "denied": b.denied,
            "bytesIn": b.bytes_in,
            "bytesOut": b.bytes_out,
            "totalBytes": b.bytes_in + b.bytes_out,
        }));
    }

    // Ensure sparklines always have at least 2 points to draw a baseline.
    for t in [
        &mut trend_requests,
        &mut trend_bytes_in,
        &mut trend_bytes_out,
        &mut trend_allowed,
        &mut trend_denied,
    ] {
        if t.len() == 1 {
            t.insert(0, 0);
        }
    }

    let mut by_key_vec: Vec<Value> = by_key
        .into_iter()
        .map(|(key_name, a)| {
            json!({
                "keyName": key_name,
                "requests": a.requests,
                "allowed": a.allowed,
                "denied": a.denied,
                "bytesIn": a.bytes_in,
                "bytesOut": a.bytes_out,
                "totalBytes": a.bytes_in + a.bytes_out,
                "lastUsed": a.last_used,
            })
        })
        .collect();
    by_key_vec.sort_by(|a, b| {
        let ba = a.get("totalBytes").and_then(Value::as_u64).unwrap_or(0);
        let bb = b.get("totalBytes").and_then(Value::as_u64).unwrap_or(0);
        bb.cmp(&ba)
    });

    let mut by_host_vec: Vec<Value> = by_host
        .into_iter()
        .map(|(host, a)| {
            json!({
                "host": host,
                "requests": a.requests,
                "allowed": a.allowed,
                "denied": a.denied,
                "bytesIn": a.bytes_in,
                "bytesOut": a.bytes_out,
                "totalBytes": a.bytes_in + a.bytes_out,
                "lastUsed": a.last_used,
            })
        })
        .collect();
    by_host_vec.sort_by(|a, b| {
        let ba = a.get("totalBytes").and_then(Value::as_u64).unwrap_or(0);
        let bb = b.get("totalBytes").and_then(Value::as_u64).unwrap_or(0);
        bb.cmp(&ba)
    });
    by_host_vec.truncate(MAX_HOSTS);

    let mut error_breakdown: Vec<Value> = errors
        .into_iter()
        .map(|(reason, count)| json!({ "reason": reason, "count": count }))
        .collect();
    error_breakdown.sort_by(|a, b| {
        let ca = a.get("count").and_then(Value::as_u64).unwrap_or(0);
        let cb = b.get("count").and_then(Value::as_u64).unwrap_or(0);
        cb.cmp(&ca)
    });

    let (active_connections, live_requests, denied_auth, denied_rate, denied_policy, upstream_errors) =
        match db_sync::metrics() {
            Some(m) => (
                m.active.load(std::sync::atomic::Ordering::Relaxed),
                m.requests.load(std::sync::atomic::Ordering::Relaxed),
                m.denied_auth.load(std::sync::atomic::Ordering::Relaxed),
                m.denied_rate.load(std::sync::atomic::Ordering::Relaxed),
                m.denied_policy.load(std::sync::atomic::Ordering::Relaxed),
                m.upstream_errors.load(std::sync::atomic::Ordering::Relaxed),
            ),
            None => (0, 0, 0, 0, 0, 0),
        };

    let (public_no_auth, public_bandwidth_bps) = match db_sync::config() {
        Some(cfg) => (cfg.public_no_auth, cfg.public_bandwidth_bytes_per_sec),
        None => (true, 524_288),
    };

    let (cooldown_secs, auto_rotate) = match db_sync::vpn() {
        Some(v) => (v.cooldown_secs(), v.auto_rotate_enabled()),
        None => (20, false),
    };

    let watchdog = match db_sync::vpn() {
        Some(vpn) => tokio::time::timeout(Duration::from_secs(2), vpn.status()).await.ok(),
        None => None,
    };

    Ok(Json(json!({
        "period": period,
        "totals": {
            "totalRequests": total_requests,
            "allowedRequests": allowed_requests,
            "deniedRequests": denied_requests,
            "bytesIn": bytes_in_total,
            "bytesOut": bytes_out_total,
            "totalBytes": bytes_in_total + bytes_out_total,
            "activeConnections": active_connections,
            "liveRequests": live_requests,
            "deniedAuth": denied_auth,
            "deniedRate": denied_rate,
            "deniedPolicy": denied_policy,
            "upstreamErrors": upstream_errors,
            "activeKeys": active_keys,
            "publicNoAuth": public_no_auth,
            "publicBandwidthBps": public_bandwidth_bps,
            "cooldownSecs": cooldown_secs,
            "autoRotate": auto_rotate,
        },
        "trends": {
            "requests": trend_requests,
            "bytesIn": trend_bytes_in,
            "bytesOut": trend_bytes_out,
            "allowed": trend_allowed,
            "denied": trend_denied,
        },
        "series": series,
        "heatTimestamps": heat_timestamps,
        "byKey": by_key_vec,
        "byHost": by_host_vec,
        "errorBreakdown": error_breakdown,
        "recentRequests": recent_requests,
        "watchdog": watchdog,
    })))
}

pub async fn rotate_vpn(Authenticated(user): Authenticated<User>, request: Request) -> laravel::Result<Json<Value>> {
    if !AdminPolicy::view_panel(&user) {
        return Err(laravel::abort(403));
    }
    let body = request.json::<Value>().ok();
    let reason = body
        .as_ref()
        .and_then(|v| {
            v.get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "halogen-panel".to_owned());
    let target = body.as_ref().and_then(|v| {
        v.get("profile")
            .or_else(|| v.get("region"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    let Some(vpn) = db_sync::vpn() else {
        return Ok(Json(json!({
            "ok": false,
            "rotated": false,
            "message": "Native VPN engine is not running.",
        })));
    };
    let result = match target.as_deref() {
        Some(t) => vpn.switch_profile(t, &reason).await,
        None => vpn.rotate_manual(&reason, true).await,
    };
    match result {
        Ok(true) => {
            let watchdog = tokio::time::timeout(Duration::from_secs(4), vpn.status()).await.ok();
            let exit_ip = watchdog.as_ref().and_then(|w| w.get("exit_ip")).and_then(Value::as_str);
            let profile = watchdog.as_ref().and_then(|w| w.get("profile")).and_then(Value::as_str);
            let message = match (exit_ip, profile) {
                (Some(ip), Some(prof)) => format!("Rotated to {ip} ({prof})."),
                (Some(ip), None) => format!("Rotated to {ip}."),
                _ => "VPN exit rotation requested.".to_owned(),
            };
            Ok(Json(json!({
                "ok": true,
                "rotated": true,
                "message": message,
                "watchdog": watchdog,
            })))
        }
        Ok(false) => Ok(Json(json!({
            "ok": true,
            "rotated": false,
            "message": if target.is_some() {
                "Already connected to that profile (or switch in progress)."
            } else {
                "Rotation skipped (already in progress)."
            },
        }))),
        Err(err) => Ok(Json(json!({
            "ok": false,
            "rotated": false,
            "message": format!("Rotation failed: {err}"),
        }))),
    }
}

pub async fn optimize_vpn(Authenticated(user): Authenticated<User>, request: Request) -> laravel::Result<Json<Value>> {
    if !AdminPolicy::view_panel(&user) {
        return Err(laravel::abort(403));
    }
    let reason = request
        .json::<Value>()
        .ok()
        .and_then(|v| {
            v.get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "halogen-optimize".to_owned());
    let Some(vpn) = db_sync::vpn() else {
        return Ok(Json(json!({
            "ok": false,
            "switched": false,
            "message": "Native VPN engine is not running.",
        })));
    };
    match vpn.optimize_fastest(&reason).await {
        Ok(switched) => {
            let watchdog = tokio::time::timeout(Duration::from_secs(4), vpn.status()).await.ok();
            let profile = watchdog.as_ref().and_then(|w| w.get("profile")).and_then(Value::as_str);
            let latency_ms = watchdog
                .as_ref()
                .and_then(|w| w.get("latency_ms"))
                .and_then(Value::as_u64);
            let message = match (switched, profile, latency_ms) {
                (true, Some(prof), Some(ms)) => format!("Switched to fastest profile {prof} ({ms} ms)."),
                (true, Some(prof), None) => format!("Switched to fastest profile {prof}."),
                (false, Some(prof), Some(ms)) => format!("Already on fastest profile {prof} ({ms} ms)."),
                (false, Some(prof), None) => format!("Kept active profile {prof}."),
                _ => "Latency optimization completed.".to_owned(),
            };
            Ok(Json(json!({
                "ok": true,
                "switched": switched,
                "message": message,
                "watchdog": watchdog,
            })))
        }
        Err(err) => Ok(Json(json!({
            "ok": false,
            "switched": false,
            "message": format!("Optimization failed: {err}"),
        }))),
    }
}

fn hour_bucket_label(ts: &str) -> String {
    if ts.len() >= 13 {
        format!("{}:00", &ts[11..13])
    } else {
        ts.to_owned()
    }
}

fn day_bucket_label(ts: &str) -> String {
    if ts.len() >= 10 {
        ts[0..10].to_owned()
    } else {
        ts.to_owned()
    }
}

/// Parses the date/time prefix of an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS...`) into Unix seconds.
fn parse_iso_epoch_secs(ts: &str) -> Option<i64> {
    let bytes = ts.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let year: i64 = ts.get(0..4)?.parse().ok()?;
    let month: i64 = ts.get(5..7)?.parse().ok()?;
    let day: i64 = ts.get(8..10)?.parse().ok()?;
    let hour: i64 = ts.get(11..13)?.parse().ok()?;
    let min: i64 = ts.get(14..16)?.parse().ok()?;
    let sec: i64 = ts.get(17..19)?.parse().ok()?;

    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// Howard Hinnant's civil-from-days inverse (UTC).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
