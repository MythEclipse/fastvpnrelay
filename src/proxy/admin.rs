//! Loopback-only admin endpoints: health, status, metrics, and manual rotation.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::proxy::relay::Relay;

pub fn load_admin_token(relay: &Relay) -> Option<String> {
    if let Ok(tok) = std::env::var("FASTVPNRELAY_ADMIN_TOKEN")
        && !tok.is_empty()
    {
        return Some(tok);
    }
    std::fs::read_to_string(&relay.cfg.admin_token_file)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn token_matches(provided: Option<&str>, expected: Option<&str>) -> bool {
    match (provided, expected) {
        (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
            let ha = Sha256::digest(a.as_bytes());
            let hb = Sha256::digest(b.as_bytes());
            bool::from(ha.as_slice().ct_eq(hb.as_slice()))
        }
        _ => false,
    }
}

pub async fn serve(listener: TcpListener, relay: Arc<Relay>) {
    loop {
        match listener.accept().await {
            Ok((mut stream, peer)) => {
                if !peer.ip().is_loopback() {
                    let _ = stream.shutdown().await;
                    continue;
                }
                let relay = Arc::clone(&relay);
                tokio::spawn(async move {
                    if let Err(err) = handle(&mut stream, relay).await {
                        tracing::debug!(%peer, error = %err, "admin request failed");
                    }
                });
            }
            Err(err) => tracing::warn!(error = %err, "admin accept failed"),
        }
    }
}

async fn handle<S: AsyncReadExt + AsyncWriteExt + Unpin>(stream: &mut S, relay: Arc<Relay>) -> Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16_384 {
            return respond(stream, 400, "Bad Request").await;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end]).unwrap_or("");
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let mut auth = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            auth = value
                .trim()
                .strip_prefix("Bearer ")
                .or_else(|| value.trim().strip_prefix("bearer "));
        }
    }

    match (method, path) {
        ("GET", "/health") => {
            let body = json!({
                "status": "ok",
                "service": "fastvpnrelay",
                "keys": relay.keys.key_count().await,
                "active": relay.metrics.active.load(std::sync::atomic::Ordering::Relaxed),
            });
            respond_json(stream, 200, &body).await
        }
        ("GET", "/status") => {
            let vpn_status = tokio::time::timeout(Duration::from_secs(8), relay.vpn.status())
                .await
                .ok();
            let body = json!({
                "status": "ok",
                "protocol": relay.vpn.protocol(),
                "metrics": relay.metrics.snapshot(),
                "keys": relay.keys.key_count().await,
                "vpn": vpn_status,
                "watchdog": vpn_status,
            });
            respond_json(stream, 200, &body).await
        }
        ("GET", "/metrics") => {
            let m = relay.metrics.snapshot();
            let mut out = String::new();
            for (k, v) in m.as_object().unwrap() {
                out.push_str(&format!("fastvpnrelay_{} {}\n", k, v));
            }
            out.push_str(&format!("fastvpnrelay_active_keys {}\n", relay.keys.key_count().await));
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                out.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(out.as_bytes()).await?;
            Ok(())
        }
        ("POST", "/rotate") => {
            let expected = load_admin_token(&relay);
            if !token_matches(auth, expected.as_deref()) {
                return respond(stream, 401, "Unauthorized").await;
            }
            let body_bytes = &buf[head_end..];
            let reason = serde_json::from_slice::<serde_json::Value>(body_bytes)
                .ok()
                .and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(str::to_string))
                .unwrap_or_else(|| "admin_api".to_string());
            match relay.vpn.rotate(&reason, true).await {
                Ok(rotated) => respond_json(stream, 200, &json!({"ok": true, "rotated": rotated})).await,
                Err(err) => {
                    tracing::warn!(error = %err, "admin rotation failed");
                    respond_json(stream, 502, &json!({"ok": false, "error": format!("{err}")})).await
                }
            }
        }
        ("POST", "/optimize") => {
            let expected = load_admin_token(&relay);
            if !token_matches(auth, expected.as_deref()) {
                return respond(stream, 401, "Unauthorized").await;
            }
            let body_bytes = &buf[head_end..];
            let reason = serde_json::from_slice::<serde_json::Value>(body_bytes)
                .ok()
                .and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(str::to_string))
                .unwrap_or_else(|| "admin_optimize".to_string());
            match relay.vpn.optimize_fastest(&reason).await {
                Ok(switched) => respond_json(stream, 200, &json!({"ok": true, "switched": switched})).await,
                Err(err) => {
                    tracing::warn!(error = %err, "admin latency optimization failed");
                    respond_json(stream, 502, &json!({"ok": false, "error": format!("{err}")})).await
                }
            }
        }
        _ => respond(stream, 404, "Not Found").await,
    }
}

async fn respond_json<S: AsyncWriteExt + Unpin>(stream: &mut S, code: u16, body: &serde_json::Value) -> Result<()> {
    let text = serde_json::to_string(body)?;
    let reason = if code == 200 { "OK" } else { "Bad Gateway" };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(text.as_bytes()).await?;
    Ok(())
}

async fn respond<S: AsyncWriteExt + Unpin>(stream: &mut S, code: u16, reason: &str) -> Result<()> {
    let body = format!("fastvpnrelay: {code} {reason}\n");
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    Ok(())
}
