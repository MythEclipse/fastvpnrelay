//! Watchdog status/rotate integration on the loopback-only VPN sidecar.
//!
//! The public relay never exposes the watchdog directly. Rotation is gated by
//! a cooldown and in-flight deduplication so a burst of public failures cannot
//! churn the VPN exit.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, watch};

pub struct Rotator {
    rotate_url: String,
    status_url: String,
    enabled: bool,
    cooldown: Duration,
    state: Mutex<RotationState>,
}

struct RotationState {
    last_rotated: Option<Instant>,
    /// Sender is kept in state while rotation is in flight; waiters hold the receiver.
    inflight: Option<(watch::Sender<bool>, watch::Receiver<bool>)>,
}

impl Rotator {
    pub fn new(rotate_url: String, status_url: String, enabled: bool, cooldown_secs: u64) -> Self {
        Self {
            rotate_url,
            status_url,
            enabled,
            cooldown: Duration::from_secs(cooldown_secs.max(1)),
            state: Mutex::new(RotationState {
                last_rotated: None,
                inflight: None,
            }),
        }
    }

    pub fn cooldown_secs(&self) -> u64 {
        self.cooldown.as_secs()
    }

    pub fn auto_rotate_enabled(&self) -> bool {
        self.enabled
    }

    pub async fn status(&self) -> Result<Value> {
        loopback_get(&self.status_url).await
    }

    /// Wait briefly if a VPN exit rotation is currently in flight so new proxy
    /// requests land on the fresh tunnel instead of failing with 502.
    pub async fn wait_if_rotating(&self) {
        let rx = {
            let state = self.state.lock().await;
            state.inflight.as_ref().map(|(_, rx)| rx.clone())
        };
        if let Some(mut rx) = rx {
            let _ = tokio::time::timeout(Duration::from_secs(15), async {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }
    }

    /// Trigger a rotation, respecting `auto_rotate` unless `force` is true.
    /// Returns true if this caller initiated the rotation.
    pub async fn rotate(&self, reason: &str, force: bool) -> Result<bool> {
        if !self.enabled && !force {
            return Ok(false);
        }
        self.rotate_manual(reason, force).await
    }

    /// Trigger an explicit manual rotation regardless of `auto_rotate`.
    /// Still respects cooldown unless `bypass_cooldown` is true, and deduplicates concurrent callers.
    pub async fn rotate_manual(&self, reason: &str, bypass_cooldown: bool) -> Result<bool> {
        let (waiter, leader) = {
            let mut state = self.state.lock().await;
            if !bypass_cooldown
                && let Some(at) = state.last_rotated
                && at.elapsed() < self.cooldown
            {
                return Ok(false);
            }
            if let Some((_, rx)) = &state.inflight {
                (Some(rx.clone()), false)
            } else {
                let (tx, rx) = watch::channel(false);
                state.inflight = Some((tx, rx));
                (None, true)
            }
        };
        if let Some(mut rx) = waiter {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            return Ok(false);
        }
        if !leader {
            return Ok(false);
        }

        let result = loopback_post(&self.rotate_url, reason).await;
        let mut state = self.state.lock().await;
        state.last_rotated = Some(Instant::now());
        if let Some((tx, _)) = state.inflight.take() {
            let _ = tx.send(true);
        }
        drop(state);
        result?;
        Ok(true)
    }
}

fn validate_loopback_url(url: &str) -> Result<(String, String)> {
    let rest = url
        .strip_prefix("http://")
        .context("rotate/status URL must use http://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().context("invalid port")?),
        None => (authority, 80),
    };
    if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
        bail!("refusing non-loopback watchdog URL");
    }
    Ok((format!("{host}:{port}"), format!("/{path}")))
}

async fn loopback_get(url: &str) -> Result<Value> {
    let (authority, path) = validate_loopback_url(url)?;
    let mut stream = tokio::time::timeout(Duration::from_secs(8), tokio::net::TcpStream::connect(&authority))
        .await
        .context("watchdog connect timeout")?
        .context("watchdog connect failed")?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    read_json_response(&mut stream).await
}

async fn loopback_post(url: &str, reason: &str) -> Result<()> {
    let (authority, path) = validate_loopback_url(url)?;
    let mut stream = tokio::time::timeout(Duration::from_secs(35), tokio::net::TcpStream::connect(&authority))
        .await
        .context("watchdog connect timeout")?
        .context("watchdog connect failed")?;
    let body = serde_json::json!({ "reason": reason }).to_string();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await?;
    let value = read_json_response(&mut stream).await?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        bail!("watchdog rotation failed: {value}");
    }
    tracing::info!(reason = reason, response = %value, "VPN exit rotated");
    Ok(())
}

/// Minimal HTTP/1.1 response reader for loopback JSON endpoints.
async fn read_json_response(stream: &mut tokio::net::TcpStream) -> Result<Value> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 65_536 {
            bail!("watchdog response headers too large");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("watchdog closed connection before headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end]).context("invalid watchdog headers")?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .context("missing status line")?
        .parse()
        .context("invalid status")?;
    // Watchdog uses Connection: close; collect the full body (which can arrive
    // in multiple TCP segments, especially for /status with rotation history).
    let mut body = buf[header_end..].to_vec();
    loop {
        if body.len() > 1_048_576 {
            bail!("watchdog response body too large");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    if !(200..300).contains(&status) {
        bail!("watchdog returned HTTP {status}");
    }
    serde_json::from_slice(&body).context("invalid watchdog JSON")
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_loopback_url() {
        assert!(validate_loopback_url("http://127.0.0.1:18889/rotate").is_ok());
        assert!(validate_loopback_url("http://169.254.169.254/latest/").is_err());
        assert!(validate_loopback_url("https://127.0.0.1:18889/rotate").is_err());
    }

    #[tokio::test]
    async fn wait_if_rotating_returns_immediately_when_idle() {
        let rotator = Rotator::new(
            "http://127.0.0.1:18889/rotate".into(),
            "http://127.0.0.1:18889/status".into(),
            false,
            5,
        );
        tokio::time::timeout(Duration::from_millis(200), rotator.wait_if_rotating())
            .await
            .expect("wait_if_rotating should return immediately when idle");
    }
}
