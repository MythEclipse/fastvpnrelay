use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use laravel::http::{HeaderMap, HeaderValue, StatusCode, header};
use laravel::prelude::*;
use serde_json::{Value, json};

use crate::models::RelayKey;
use crate::proxy::auth::hash_token;
use crate::proxy::db_sync;

const MAX_TRACKED_IPS: usize = 4_096;
const PUBLIC_ROTATE_GLOBAL_COOLDOWN: Duration = Duration::from_secs(5);
const PUBLIC_ROTATE_IP_WINDOW: Duration = Duration::from_secs(60);
const PUBLIC_ROTATE_IP_LIMIT: u32 = 12;
const PUBLIC_STATUS_IP_WINDOW: Duration = Duration::from_secs(60);
const PUBLIC_STATUS_IP_LIMIT: u32 = 30;

#[derive(Clone, Copy)]
struct WindowEntry {
    window_start: Instant,
    count: u32,
}

#[derive(Default)]
struct PublicRateLimiter {
    last_global_rotate: Option<Instant>,
    rotate_by_ip: HashMap<String, WindowEntry>,
    status_by_ip: HashMap<String, WindowEntry>,
}

impl PublicRateLimiter {
    fn check_rotate(&mut self, ip: &str, now: Instant) -> Result<(), u64> {
        if let Some(last) = self.last_global_rotate {
            let elapsed = now.duration_since(last);
            if elapsed < PUBLIC_ROTATE_GLOBAL_COOLDOWN {
                return Err(PUBLIC_ROTATE_GLOBAL_COOLDOWN.saturating_sub(elapsed).as_secs().max(1));
            }
        }

        prune_if_full(&mut self.rotate_by_ip, now, PUBLIC_ROTATE_IP_WINDOW);
        let entry = self.rotate_by_ip.entry(ip.to_owned()).or_insert(WindowEntry {
            window_start: now,
            count: 0,
        });
        let elapsed = now.duration_since(entry.window_start);
        if elapsed >= PUBLIC_ROTATE_IP_WINDOW {
            entry.window_start = now;
            entry.count = 0;
        }
        if entry.count >= PUBLIC_ROTATE_IP_LIMIT {
            return Err(PUBLIC_ROTATE_IP_WINDOW.saturating_sub(elapsed).as_secs().max(1));
        }

        entry.count += 1;
        self.last_global_rotate = Some(now);
        Ok(())
    }

    fn check_status(&mut self, ip: &str, now: Instant) -> Result<(), u64> {
        prune_if_full(&mut self.status_by_ip, now, PUBLIC_STATUS_IP_WINDOW);
        let entry = self.status_by_ip.entry(ip.to_owned()).or_insert(WindowEntry {
            window_start: now,
            count: 0,
        });
        let elapsed = now.duration_since(entry.window_start);
        if elapsed >= PUBLIC_STATUS_IP_WINDOW {
            entry.window_start = now;
            entry.count = 0;
        }
        if entry.count >= PUBLIC_STATUS_IP_LIMIT {
            return Err(PUBLIC_STATUS_IP_WINDOW.saturating_sub(elapsed).as_secs().max(1));
        }
        entry.count += 1;
        Ok(())
    }
}

fn prune_if_full(map: &mut HashMap<String, WindowEntry>, now: Instant, window: Duration) {
    if map.len() < MAX_TRACKED_IPS {
        return;
    }
    map.retain(|_, entry| now.duration_since(entry.window_start) < window);
    if map.len() >= MAX_TRACKED_IPS {
        map.clear();
    }
}

fn public_limiter() -> &'static Mutex<PublicRateLimiter> {
    static LIMITER: OnceLock<Mutex<PublicRateLimiter>> = OnceLock::new();
    LIMITER.get_or_init(|| Mutex::new(PublicRateLimiter::default()))
}

fn rate_limited_response(retry_after_secs: u64) -> (StatusCode, HeaderMap, Json<Value>) {
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        headers.insert(header::RETRY_AFTER, value);
    }
    (
        StatusCode::TOO_MANY_REQUESTS,
        headers,
        Json(json!({
            "ok": false,
            "error": "rate_limited",
            "retry_after_secs": retry_after_secs,
        })),
    )
}

fn json_response(status: StatusCode, body: Value) -> (StatusCode, HeaderMap, Json<Value>) {
    (status, HeaderMap::new(), Json(body))
}

fn client_ip(request: &Request) -> String {
    request.ip().to_string()
}

fn extract_api_token(request: &Request) -> Option<String> {
    if let Some(auth) = request.headers().get("authorization").and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            let token = rest.trim();
            if !token.is_empty() {
                return Some(token.to_owned());
            }
        }
    }
    if let Some(key) = request.headers().get("x-api-key").and_then(|v| v.to_str().ok()) {
        let token = key.trim();
        if !token.is_empty() {
            return Some(token.to_owned());
        }
    }
    None
}

async fn resolve_api_caller(request: &Request) -> laravel::Result<Option<String>> {
    let Some(token) = extract_api_token(request) else {
        let allow_public = db_sync::config().map(|c| c.public_no_auth).unwrap_or(true);
        return Ok(allow_public.then(|| "public".to_owned()));
    };
    let hash = hash_token(&token);
    let key = RelayKey::query()
        .filter(RelayKey::enabled.eq(true))
        .filter(RelayKey::token_hash.eq(&hash))
        .first()
        .await?;
    Ok(key.map(|k| k.name))
}

/// `GET /api/vpn` — returns the current VPN exit status (public when `public_no_auth` is enabled, rate-limited per IP).
pub async fn status(request: Request) -> laravel::Result<(StatusCode, HeaderMap, Json<Value>)> {
    let Some(caller) = resolve_api_caller(&request).await? else {
        return Ok(json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "unauthorized" }),
        ));
    };

    if caller == "public" {
        let ip = client_ip(&request);
        let check = public_limiter()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_status(&ip, Instant::now());
        if let Err(retry_after) = check {
            return Ok(rate_limited_response(retry_after));
        }
    }

    let Some(rotator) = db_sync::rotator() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "watchdog unavailable" }),
        ));
    };

    let watchdog = tokio::time::timeout(Duration::from_secs(4), rotator.status())
        .await
        .ok()
        .and_then(Result::ok);

    Ok(json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "key": caller,
            "cooldown_secs": rotator.cooldown_secs(),
            "auto_rotate": rotator.auto_rotate_enabled(),
            "watchdog": watchdog,
        }),
    ))
}

/// `POST /api/rotate` — requests a VPN exit rotation (respecting cooldown).
/// Public callers are rate-limited globally (1/5s) and per IP (12/min); invalid/revoked tokens still return `401`.
pub async fn store(request: Request) -> laravel::Result<(StatusCode, HeaderMap, Json<Value>)> {
    let Some(caller) = resolve_api_caller(&request).await? else {
        return Ok(json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "unauthorized" }),
        ));
    };

    if caller == "public" {
        let ip = client_ip(&request);
        let check = public_limiter()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_rotate(&ip, Instant::now());
        if let Err(retry_after) = check {
            return Ok(rate_limited_response(retry_after));
        }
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
        .unwrap_or_else(|| format!("api:{caller}"));

    let Some(rotator) = db_sync::rotator() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "watchdog unavailable" }),
        ));
    };

    match rotator.rotate_manual(&reason, false).await {
        Ok(rotated) => {
            let watchdog = tokio::time::timeout(Duration::from_secs(4), rotator.status())
                .await
                .ok()
                .and_then(Result::ok);
            let profile = watchdog.as_ref().and_then(|w| w.get("profile")).cloned();
            let exit_ip = watchdog.as_ref().and_then(|w| w.get("exit_ip")).cloned();
            Ok(json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "rotated": rotated,
                    "cooldown_secs": rotator.cooldown_secs(),
                    "profile": profile,
                    "exit_ip": exit_ip,
                    "watchdog": watchdog,
                }),
            ))
        }
        Err(err) => Ok(json_response(
            StatusCode::BAD_GATEWAY,
            json!({ "ok": false, "error": err.to_string() }),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_rotate_enforces_global_cooldown_and_per_ip_window() {
        let mut limiter = PublicRateLimiter::default();
        let t0 = Instant::now();

        assert!(limiter.check_rotate("1.2.3.4", t0).is_ok());
        // Immediate second request hits global 5s cooldown.
        assert!(
            limiter
                .check_rotate("5.6.7.8", t0 + Duration::from_secs(1))
                .unwrap_err()
                >= 3
        );

        // Next 11 requests from the same IP spaced 5s apart succeed (12 total within 60s).
        for i in 1..PUBLIC_ROTATE_IP_LIMIT {
            assert!(
                limiter
                    .check_rotate("1.2.3.4", t0 + Duration::from_secs(u64::from(i) * 5))
                    .is_ok()
            );
        }

        // 13th request from the same IP within 60s is rejected even after global cooldown.
        let err = limiter
            .check_rotate("1.2.3.4", t0 + Duration::from_secs(59))
            .unwrap_err();
        assert!(err > 0);
    }

    #[test]
    fn public_status_enforces_per_ip_window() {
        let mut limiter = PublicRateLimiter::default();
        let t0 = Instant::now();

        for _ in 0..PUBLIC_STATUS_IP_LIMIT {
            assert!(limiter.check_status("1.2.3.4", t0).is_ok());
        }
        assert!(limiter.check_status("1.2.3.4", t0 + Duration::from_secs(1)).is_err());
        assert!(limiter.check_status("9.9.9.9", t0 + Duration::from_secs(1)).is_ok());
    }
}
