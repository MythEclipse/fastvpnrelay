use std::time::{Duration, Instant};

use laravel::http::{HeaderMap, StatusCode};
use laravel::prelude::*;
use serde_json::{Value, json};

use crate::http::handlers::api_shared::{
    client_ip, json_response, public_limiter, rate_limited_response, resolve_api_caller,
};
use crate::proxy::db_sync;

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

    let Some(vpn) = db_sync::vpn() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "native VPN engine unavailable" }),
        ));
    };

    let vpn_status = tokio::time::timeout(Duration::from_secs(4), vpn.status()).await.ok();

    Ok(json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "key": caller,
            "protocol": vpn.protocol(),
            "cooldown_secs": vpn.cooldown_secs(),
            "auto_rotate": vpn.auto_rotate_enabled(),
            "watchdog": vpn_status,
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

    let Some(vpn) = db_sync::vpn() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "native VPN engine unavailable" }),
        ));
    };

    match vpn.rotate_manual(&reason, false).await {
        Ok(rotated) => {
            let vpn_status = tokio::time::timeout(Duration::from_secs(4), vpn.status()).await.ok();
            let profile = vpn_status.as_ref().and_then(|w| w.get("profile")).cloned();
            let exit_ip = vpn_status.as_ref().and_then(|w| w.get("exit_ip")).cloned();
            Ok(json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "rotated": rotated,
                    "protocol": vpn.protocol(),
                    "cooldown_secs": vpn.cooldown_secs(),
                    "profile": profile,
                    "exit_ip": exit_ip,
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
