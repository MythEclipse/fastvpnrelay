//! `POST /api/region` — single HTTP request egress through a region-specific
//! VPN tunnel.
//!
//! The region applies to this request only: the global active VPN tunnel
//! (`POST /api/rotate`, the proxy relay, auto-rotation) is never touched.
//! Region selection is resolved, a tunnel for that region is dialed lazily and
//! reused per region for the lifetime of the process, one HTTP request is sent
//! through it, and the origin response is returned to the caller.
//!
//! Auth and public rate limiting mirror `POST /api/rotate`, except that the
//! public region bucket is its own per-IP window (independent of the rotate
//! global cooldown) so neither endpoint can throttle the other.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use laravel::http::{HeaderMap, StatusCode};
use laravel::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http::handlers::api_shared::{
    client_ip, json_response, public_limiter, rate_limited_response, resolve_api_caller,
};
use crate::proxy::db_sync;
use crate::proxy::db_sync::UsageRecord;
use crate::proxy::policy::{PolicyError, Target};

/// Cap on the proxied response body returned to the API caller.
const MAX_RESPONSE_BODY: usize = 1_048_576;

#[derive(Deserialize, Default)]
struct RegionRequest {
    #[serde(default)]
    region: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

/// `POST /api/region` — open one HTTP request through a region-specific VPN tunnel.
///
/// Body: `{ "region": "SG", "target": "example.com", "port": 443, "method": "GET", "path": "/" }`
///
/// Returns `200` with the proxied response, or `400`/`403`/`502`/`503`/`504`
/// with `{ "ok": false, "error": ... }`. Never mutates the globally active VPN tunnel.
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
            .check_region(&ip, Instant::now());
        if let Err(retry_after) = check {
            return Ok(rate_limited_response(retry_after));
        }
    }

    let Some(value) = request.json::<Value>().ok() else {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "invalid JSON body" }),
        ));
    };
    let Ok(body) = serde_json::from_value::<RegionRequest>(value) else {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "invalid JSON body" }),
        ));
    };

    let region = body.region.trim().to_ascii_uppercase();
    if region.is_empty() {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "region is required" }),
        ));
    }
    if region.len() != 2 || !region.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "region must be a 2-letter code (e.g. SG)" }),
        ));
    }

    let target_host = body.target.trim();
    if target_host.is_empty() {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "target is required" }),
        ));
    }

    let port = body.port.unwrap_or(443);
    let method = body
        .method
        .as_deref()
        .filter(|m| !m.is_empty())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if !method.is_ascii() || method.contains(|c: char| c.is_ascii_control()) || method.contains(' ') {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "invalid method" }),
        ));
    }
    let path = body.path.as_deref().filter(|p| !p.is_empty()).unwrap_or("/");
    if !path.starts_with('/') {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "path must start with '/'" }),
        ));
    }

    let Some(cfg) = db_sync::config() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "proxy configuration unavailable" }),
        ));
    };

    // SSRF/port policy is enforced exactly as for the proxy relay.
    let target = Target {
        host: target_host.to_owned(),
        port,
    };
    let ips = match cfg.resolve_targets(&target).await {
        Ok(ips) => ips,
        Err(PolicyError::BlockedPort) | Err(PolicyError::BlockedAddress) => {
            return Ok(json_response(
                StatusCode::FORBIDDEN,
                json!({ "ok": false, "error": "blocked destination" }),
            ));
        }
        Err(PolicyError::ResolveFailed) => {
            return Ok(json_response(
                StatusCode::BAD_GATEWAY,
                json!({ "ok": false, "error": "resolve failed" }),
            ));
        }
    };
    let ip = ips[0];
    let dest = SocketAddr::new(ip, port);

    let Some(vpn) = db_sync::vpn() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "native VPN engine unavailable" }),
        ));
    };

    // Dial through the region-specific tunnel only. This never touches the
    // globally active tunnel or rotation state.
    vpn.wait_if_region_rotating(&region).await;
    let connect_timeout = Duration::from_secs(
        cfg.vpn_connect_timeout_secs
            .saturating_add(cfg.tunnel_connect_timeout_secs)
            .max(1),
    );
    let mut stream = match tokio::time::timeout(connect_timeout, vpn.dial_region(&region, dest)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            return Ok(json_response(
                StatusCode::BAD_GATEWAY,
                json!({ "ok": false, "error": format!("region {region} tunnel dial failed: {err}") }),
            ));
        }
        Err(_) => {
            return Ok(json_response(
                StatusCode::GATEWAY_TIMEOUT,
                json!({ "ok": false, "error": format!("region {region} tunnel dial timeout") }),
            ));
        }
    };

    let authority = target.authority();
    let request_head = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request_head.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return Ok(json_response(
            StatusCode::BAD_GATEWAY,
            json!({ "ok": false, "error": "failed to write request through region tunnel" }),
        ));
    }

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let read_result = tokio::time::timeout(Duration::from_secs(cfg.connect_timeout_secs), async {
        loop {
            if buf.len() >= MAX_RESPONSE_BODY {
                break;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok::<(), io::Error>(())
    })
    .await;

    match &read_result {
        Err(_) => {
            return Ok(json_response(
                StatusCode::GATEWAY_TIMEOUT,
                json!({ "ok": false, "error": "region origin read timeout" }),
            ));
        }
        Ok(Err(err)) => {
            return Ok(json_response(
                StatusCode::BAD_GATEWAY,
                json!({ "ok": false, "error": format!("region origin read failed: {err}") }),
            ));
        }
        Ok(Ok(())) => {}
    }

    let (head, origin_body) = split_http_response(&buf);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    db_sync::record_usage_if_context(UsageRecord {
        key_name: &caller,
        method: &method,
        host: target_host,
        port,
        allowed: true,
        reason: None,
        bytes_in: origin_body.len() as u64,
        bytes_out: request_head.len() as u64,
    })
    .await;

    Ok(json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "region": region,
            "target": target_host,
            "port": port,
            "method": method,
            "path": path,
            "status": status,
            "body": String::from_utf8_lossy(origin_body),
        }),
    ))
}

/// Split a raw HTTP response into its head and body at the first blank line.
fn split_http_response(raw: &[u8]) -> (String, &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (String::from_utf8_lossy(&raw[..pos]).into_owned(), &raw[pos + 4..])
    } else {
        (String::from_utf8_lossy(raw).into_owned(), &[])
    }
}
