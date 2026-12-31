//! Internal loopback-only HTTP proxy bridge that routes `wreq` requests
//! strictly through the native Rust VPN tunnel (or a per-request region tunnel)
//! with constant-time secret auth and fail-closed DNS-over-VPN resolution.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OnceCell;

use crate::proxy::config::Config;
use crate::proxy::db_sync;
use crate::proxy::policy::{PolicyError, Target};
use crate::proxy::relay;
use crate::proxy::sanitize;
use crate::proxy::vpn::dns;

struct BridgeInfo {
    addr: SocketAddr,
    secret: String,
}

static BRIDGE: OnceCell<BridgeInfo> = OnceCell::const_new();

/// Build a `wreq::Client` configured with the 9router Vercel cipher profile and
/// routed strictly through the internal loopback VPN bridge.
pub async fn build_wreq_client(cfg: &Config, region: Option<&str>) -> Result<wreq::Client> {
    let bridge = ensure_bridge().await?;
    let tls = wreq::tls::TlsOptions::builder()
        .cipher_list(sanitize::RELAY_WREQ_CIPHER_LIST)
        .grease_enabled(true)
        .permute_extensions(true)
        .build();

    let mut proxy = wreq::Proxy::all(format!("http://{}", bridge.addr))?.basic_auth("bridge", &bridge.secret);
    if let Some(cc) = region {
        let mut custom = wreq::header::HeaderMap::new();
        custom.insert(
            wreq::header::HeaderName::from_static("x-bridge-region"),
            wreq::header::HeaderValue::from_str(cc).context("invalid region header")?,
        );
        proxy = proxy.custom_http_headers(custom);
    }

    let rotation_budget = cfg
        .vpn_connect_timeout_secs
        .saturating_add(cfg.vpn_probe_timeout_secs)
        .saturating_add(5);
    wreq::Client::builder()
        .tls_options(tls)
        .proxy(proxy)
        .redirect(wreq::redirect::Policy::none())
        .referer(false)
        .connect_timeout(Duration::from_secs(
            cfg.connect_timeout_secs.max(rotation_budget).max(5),
        ))
        .read_timeout(Duration::from_secs(cfg.idle_timeout_secs.max(30)))
        .build()
        .context("building wreq client over VPN bridge")
}

async fn ensure_bridge() -> Result<&'static BridgeInfo> {
    BRIDGE
        .get_or_try_init(|| async {
            let secret = hex::encode(rand::random::<[u8; 32]>());
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .context("binding internal VPN wreq bridge")?;
            let addr = listener.local_addr()?;
            let secret_clone = secret.clone();
            tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, peer)) => {
                            if !peer.ip().is_loopback() {
                                continue;
                            }
                            let expected = secret_clone.clone();
                            tokio::spawn(async move {
                                let _ = handle_conn(stream, &expected).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "wreq bridge accept failed");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            });
            Ok(BridgeInfo { addr, secret })
        })
        .await
}

fn verify_proxy_auth(headers: &[httparse::Header<'_>], expected_secret: &str) -> bool {
    let Some(raw) = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
    else {
        return false;
    };
    let Some(b64) = raw.trim().strip_prefix("Basic ") else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(creds) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((_user, pass)) = creds.split_once(':') else {
        return false;
    };
    let ha = Sha256::digest(pass.as_bytes());
    let hb = Sha256::digest(expected_secret.as_bytes());
    bool::from(ha.as_slice().ct_eq(hb.as_slice()))
}

async fn handle_conn(mut client: TcpStream, expected_secret: &str) -> Result<()> {
    let (bytes, head_end) = relay::read_head(&mut client, 65_536).await?;
    let mut headers = [httparse::EMPTY_HEADER; 96];
    let mut req = httparse::Request::new(&mut headers);
    if !req
        .parse(&bytes[..head_end])
        .map_err(|e| anyhow::anyhow!("bridge HTTP parse error: {e:?}"))?
        .is_complete()
    {
        return write_status(&mut client, 400, "Bad Request").await;
    }

    if !verify_proxy_auth(req.headers, expected_secret) {
        client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"bridge\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        let _ = client.shutdown().await;
        return Ok(());
    }

    let method = req.method.unwrap_or("").to_owned();
    let path = req.path.unwrap_or("").to_owned();
    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    let region = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("x-bridge-region"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    let (Some(cfg), Some(vpn)) = (db_sync::config(), db_sync::vpn()) else {
        return write_status(&mut client, 503, "Service Unavailable").await;
    };

    let target = match Target::parse(&path, is_connect) {
        Ok(t) => t,
        Err(_) => return write_status(&mut client, 403, "Forbidden").await,
    };

    match region.as_deref() {
        Some(cc) => vpn.wait_if_region_rotating(cc).await,
        None => vpn.wait_if_rotating().await,
    }

    let ips = match dns::resolve_targets_no_leak(vpn.as_ref(), cfg, &target, region.as_deref()).await {
        Ok(ips) => ips,
        Err(PolicyError::BlockedPort | PolicyError::BlockedAddress) => {
            return write_status(&mut client, 403, "Forbidden").await;
        }
        Err(PolicyError::ResolveFailed) => {
            return write_status(&mut client, 502, "Bad Gateway").await;
        }
    };

    let mut upstream_opt = None;
    let mut last_err = None;
    let max_attempts = 2usize;
    for attempt in 0..max_attempts {
        match region.as_deref() {
            Some(cc) => vpn.wait_if_region_rotating(cc).await,
            None => vpn.wait_if_rotating().await,
        }
        let dest = SocketAddr::new(ips[attempt % ips.len()], target.port);
        let res = match region.as_deref() {
            Some(cc) => vpn.dial_region(cc, dest).await,
            None => vpn.dial(dest).await,
        };
        match res {
            Ok(s) => {
                upstream_opt = Some(s);
                break;
            }
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < max_attempts {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }
    let Some(mut upstream) = upstream_opt else {
        if let Some(err) = last_err {
            tracing::debug!(error = %err, "wreq bridge VPN dial failed");
        }
        return write_status(&mut client, 502, "Bad Gateway").await;
    };

    let leftover = &bytes[head_end..];
    if is_connect {
        client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        client.flush().await?;
    } else {
        let origin_path = origin_form(&path);
        let rewritten = rewrite_head(&method, &origin_path, &target, req.headers)?;
        upstream.write_all(rewritten.as_bytes()).await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        upstream.flush().await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn origin_form(uri: &str) -> String {
    if let Some(rest) = uri.split_once("://").and_then(|(_, r)| r.split_once('/')) {
        format!("/{}", rest.1)
    } else {
        "/".to_owned()
    }
}

fn rewrite_head(method: &str, origin_path: &str, target: &Target, headers: &[httparse::Header<'_>]) -> Result<String> {
    let mut out = String::with_capacity(256);
    out.push_str(method);
    out.push(' ');
    out.push_str(origin_path);
    out.push_str(" HTTP/1.1\r\n");

    let mut hop = Vec::new();
    for h in headers {
        if h.name.eq_ignore_ascii_case("connection")
            && let Ok(v) = std::str::from_utf8(h.value)
        {
            for token in v.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    hop.push(trimmed);
                }
            }
        }
    }
    for h in headers {
        let name = h.name;
        if name.eq_ignore_ascii_case("x-bridge-region") || sanitize::should_drop_proxy_request_header(name, &hop) {
            continue;
        }
        let Ok(value) = std::str::from_utf8(h.value) else {
            bail!("non-UTF8 header value");
        };
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value.trim());
        out.push_str("\r\n");
    }
    if !headers.iter().any(|h| h.name.eq_ignore_ascii_case("host")) {
        out.push_str("Host: ");
        out.push_str(&target.authority());
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    Ok(out)
}

async fn write_status(stream: &mut TcpStream, code: u16, reason: &str) -> Result<()> {
    let msg = format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(msg.as_bytes()).await;
    let _ = stream.shutdown().await;
    Ok(())
}
