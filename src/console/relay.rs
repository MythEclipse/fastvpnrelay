//! Management commands for the public relay keys and native Rust VPN engine.

use std::time::Duration;

use laravel::console::{Console, command};
use laravel::model::create;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::models::{RelayKey, RelayUsage};
use crate::proxy::auth::{generate_token, hash_token};
use crate::proxy::config::Config;
use crate::proxy::db_sync;

/// Generate a new public relay API key and print its token once.
#[command("relay:token-add")]
pub async fn token_add(
    /// Human-readable key name.
    name: String,
    /// Requests per minute allowed for this key.
    #[arg(long, default_value_t = 60)]
    rpm: i64,
    /// Maximum simultaneous tunnels for this key.
    #[arg(long, default_value_t = 16)]
    max_concurrent: i64,
    console: &mut Console,
) -> laravel::Result<()> {
    let token = generate_token();
    create!(RelayKey {
        name: &name,
        token_hash: hash_token(&token),
        enabled: true,
        rpm,
        max_concurrent,
    })
    .await?;
    let _ = db_sync::sync_db_to_file().await;
    console.success(format!("Created relay key `{name}`."));
    console.line(format!("Token (shown once): {token}"));
    Ok(())
}

/// Revoke a public relay API key immediately.
#[command("relay:token-revoke")]
pub async fn token_revoke(name: String, console: &mut Console) -> laravel::Result<()> {
    let Some(mut key) = RelayKey::query().filter(RelayKey::name.eq(&name)).first().await? else {
        console.error(format!("Relay key `{name}` not found."));
        return Ok(());
    };
    key.update().enabled(false).await?;
    let _ = db_sync::sync_db_to_file().await;
    console.success(format!("Revoked relay key `{name}`."));
    Ok(())
}

/// List relay API keys without exposing their tokens or hashes.
#[command("relay:token-list")]
pub async fn token_list(console: &mut Console) -> laravel::Result<()> {
    let keys = RelayKey::query().get().await?;
    for key in keys {
        console.line(format!(
            "{}\t{}\trpm={}\tmax_concurrent={}",
            key.name,
            if key.enabled { "active" } else { "revoked" },
            key.rpm,
            key.max_concurrent
        ));
    }
    Ok(())
}

/// Print native VPN status and relay usage counts from the running relay admin endpoint.
#[command("relay:status")]
pub async fn status(console: &mut Console) -> laravel::Result<()> {
    let cfg = Config::load(None).map_err(|e| laravel::Error::msg(e.to_string()))?;
    match admin_request(cfg.admin_listen, "GET", "/status", None, None).await {
        Ok(body) => console.line(body),
        Err(err) => console.warn(format!("relay status unavailable: {err}")),
    }
    console.line(format!("active_keys={}", RelayKey::query().count().await?));
    console.line(format!("usage_rows={}", RelayUsage::query().count().await?));
    Ok(())
}

/// Ask the running relay's native VPN engine to rotate to the next profile.
#[command("relay:rotate")]
pub async fn rotate(#[arg(long)] _force: bool, console: &mut Console) -> laravel::Result<()> {
    let cfg = Config::load(None).map_err(|e| laravel::Error::msg(e.to_string()))?;
    let token = std::env::var("FASTVPNRELAY_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string(&cfg.admin_token_file)
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty());
    let payload = r#"{"reason":"console"}"#;
    match admin_request(cfg.admin_listen, "POST", "/rotate", token.as_deref(), Some(payload)).await {
        Ok(body) => console.success(format!("VPN rotation response: {body}")),
        Err(err) => console.error(format!("Rotation failed: {err}")),
    }
    Ok(())
}

/// Import legacy tokens.json keys into SQLite (runs automatically on first boot).
#[command("relay:import-tokens")]
pub async fn import_tokens(console: &mut Console) -> laravel::Result<()> {
    let cfg = Config::load(None).map_err(|e| laravel::Error::msg(e.to_string()))?;
    db_sync::set_config(std::sync::Arc::new(cfg));
    let count = db_sync::import_legacy_tokens().await?;
    console.success(format!("Imported {count} legacy relay keys."));
    Ok(())
}

async fn admin_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> anyhow::Result<String> {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await??;
    let body = body.unwrap_or("");
    let auth_hdr = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut resp)).await??;
    let text = String::from_utf8_lossy(&resp);
    let (_, resp_body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    Ok(resp_body.trim().to_owned())
}
