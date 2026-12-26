//! Management commands for the public relay keys and VPN watchdog.

use laravel::console::{Console, command};
use laravel::model::create;

use crate::models::{RelayKey, RelayUsage};
use crate::proxy::auth::{generate_token, hash_token};
use crate::proxy::config::Config;
use crate::proxy::db_sync;
use crate::proxy::rotation::Rotator;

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

/// Print VPN watchdog status and relay usage counts.
#[command("relay:status")]
pub async fn status(console: &mut Console) -> laravel::Result<()> {
    let cfg = Config::load(None).map_err(|e| laravel::Error::msg(e.to_string()))?;
    let rotator = Rotator::new(
        cfg.rotate_url.clone(),
        cfg.status_url.clone(),
        cfg.auto_rotate,
        cfg.rotate_cooldown_secs,
    );
    match rotator.status().await {
        Ok(value) => console.line(value.to_string()),
        Err(err) => console.warn(format!("watchdog status unavailable: {err}")),
    }
    console.line(format!("active_keys={}", RelayKey::query().count().await?));
    console.line(format!("usage_rows={}", RelayUsage::query().count().await?));
    Ok(())
}

/// Ask the loopback VPN watchdog for a new exit IP.
#[command("relay:rotate")]
pub async fn rotate(#[arg(long)] force: bool, console: &mut Console) -> laravel::Result<()> {
    let cfg = Config::load(None).map_err(|e| laravel::Error::msg(e.to_string()))?;
    let rotator = Rotator::new(
        cfg.rotate_url.clone(),
        cfg.status_url.clone(),
        cfg.auto_rotate,
        cfg.rotate_cooldown_secs,
    );
    match rotator.rotate("console", force).await {
        Ok(true) => console.success("VPN exit rotation requested."),
        Ok(false) => console.info("Rotation skipped (cooldown or already in progress)."),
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
