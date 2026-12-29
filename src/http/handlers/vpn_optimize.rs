use std::time::{Duration, Instant};

use laravel::http::{HeaderMap, StatusCode};
use laravel::prelude::*;
use serde_json::{Value, json};

use crate::http::handlers::api_shared::{
    client_ip, json_response, public_limiter, rate_limited_response, resolve_api_caller,
};
use crate::proxy::db_sync;

/// `POST /api/vpn/optimize` — probes all filtered regions and switches the global
/// VPN tunnel to the lowest-ping reachable profile.
/// Public callers share the rotate rate limiter; invalid/revoked tokens return `401`.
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
        .unwrap_or_else(|| format!("api_optimize:{caller}"));

    let Some(vpn) = db_sync::vpn() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "native VPN engine unavailable" }),
        ));
    };

    match vpn.optimize_fastest(&reason).await {
        Ok(switched) => {
            let vpn_status = tokio::time::timeout(Duration::from_secs(4), vpn.status()).await.ok();
            let profile = vpn_status.as_ref().and_then(|w| w.get("profile")).cloned();
            let exit_ip = vpn_status.as_ref().and_then(|w| w.get("exit_ip")).cloned();
            let latency_ms = vpn_status.as_ref().and_then(|w| w.get("latency_ms")).cloned();
            Ok(json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "switched": switched,
                    "protocol": vpn.protocol(),
                    "profile": profile,
                    "exit_ip": exit_ip,
                    "latency_ms": latency_ms,
                    "watchdog": vpn_status,
                }),
            ))
        }
        Err(err) => Ok(json_response(
            StatusCode::BAD_GATEWAY,
            json!({ "ok": false, "error": err.to_string() }),
        )),
    }
}
