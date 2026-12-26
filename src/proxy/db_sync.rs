//! Bridge between the Laravel/SQLite control plane and the hot-reloadable
//! proxy key store (`tokens.json`).
//!
//! The proxy itself stays independent of the Laravel application context:
//! Halogen writes keys to SQLite, a scoped background tick mirrors them into
//! the 0600 `tokens.json` file, and `KeyStore` hot-reloads from there. The raw
//! token is never stored in either place — only its SHA-256 hash.

use std::sync::{Arc, OnceLock};

use laravel::model::create;

use crate::models::{RelayKey, RelayUsage};
use crate::proxy::auth::{KeyRecord, KeyStore, TokenFile};
use crate::proxy::config::Config;
use crate::proxy::relay::Metrics;
use crate::proxy::vpn::EgressDialer;

static CONFIG: OnceLock<Arc<Config>> = OnceLock::new();
static KEYSTORE: OnceLock<Arc<KeyStore>> = OnceLock::new();
static VPN: OnceLock<Arc<dyn EgressDialer>> = OnceLock::new();
static METRICS: OnceLock<Arc<Metrics>> = OnceLock::new();
static CONTEXT: OnceLock<laravel::context::Context> = OnceLock::new();
static LAST_SYNCED_TOKENS: OnceLock<std::sync::Mutex<Vec<u8>>> = OnceLock::new();

pub fn set_context(ctx: laravel::context::Context) {
    let _ = CONTEXT.set(ctx);
}

pub fn set_config(cfg: Arc<Config>) {
    let _ = CONFIG.set(cfg);
}

pub fn set_metrics(metrics: Arc<Metrics>) {
    let _ = METRICS.set(metrics);
}

pub fn init(cfg: Arc<Config>, keys: Arc<KeyStore>, vpn: Arc<dyn EgressDialer>) {
    set_config(cfg);
    let _ = KEYSTORE.set(keys);
    let _ = VPN.set(vpn);
}

pub fn config() -> Option<&'static Arc<Config>> {
    CONFIG.get()
}

pub fn keystore() -> Option<&'static Arc<KeyStore>> {
    KEYSTORE.get()
}

pub fn vpn() -> Option<&'static Arc<dyn EgressDialer>> {
    VPN.get()
}

pub fn metrics() -> Option<&'static Arc<Metrics>> {
    METRICS.get()
}

/// Import keys from a legacy `tokens.json` into SQLite once, so upgrading an
/// existing deployment keeps every active client token working.
pub async fn import_legacy_tokens() -> laravel::Result<usize> {
    let Some(cfg) = CONFIG.get() else {
        return Ok(0);
    };
    import_legacy_tokens_with(cfg).await
}

pub async fn import_legacy_tokens_with(cfg: &Config) -> laravel::Result<usize> {
    if RelayKey::query().count().await? > 0 {
        return Ok(0);
    }
    let file = TokenFile::load(&cfg.tokens_file).map_err(|e| laravel::Error::msg(e.to_string()))?;
    let mut imported = 0;
    for key in file.keys {
        if !key.enabled {
            continue;
        }
        if RelayKey::query()
            .filter(RelayKey::token_hash.eq(&key.token_hash))
            .count()
            .await?
            > 0
        {
            continue;
        }
        create!(RelayKey {
            name: &key.name,
            token_hash: &key.token_hash,
            enabled: true,
            rpm: key.rpm.unwrap_or(cfg.default_rpm) as i64,
            max_concurrent: key.max_concurrent.unwrap_or(cfg.default_max_concurrent) as i64,
        })
        .await?;
        imported += 1;
    }
    if imported > 0 {
        tracing::info!(imported, "imported legacy tokens into SQLite");
    }
    Ok(imported)
}

/// Mirror enabled keys from SQLite to the 0600 token file and hot-reload the
/// in-memory store immediately (revocations take effect on the next request).
pub async fn sync_db_to_file() -> laravel::Result<usize> {
    let Some(cfg) = CONFIG.get() else {
        return Ok(0);
    };
    sync_db_to_file_with(cfg).await
}

pub async fn sync_db_to_file_with(cfg: &Config) -> laravel::Result<usize> {
    let rows = RelayKey::query().get().await?;
    let keys: Vec<KeyRecord> = rows
        .into_iter()
        .filter(|k| k.enabled)
        .map(|k| KeyRecord {
            name: k.name,
            token_hash: k.token_hash,
            enabled: true,
            rpm: Some(k.rpm as u32),
            max_concurrent: Some(k.max_concurrent as usize),
            created_at: 0,
        })
        .collect();
    let count = keys.len();
    let file = TokenFile { keys };
    let serialized = serde_json::to_vec_pretty(&file).unwrap_or_default();
    let cache = LAST_SYNCED_TOKENS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Ok(guard) = cache.lock()
        && *guard == serialized
    {
        return Ok(count);
    }
    file.save(&cfg.tokens_file)
        .map_err(|e| laravel::Error::msg(e.to_string()))?;
    if let Ok(mut guard) = cache.lock() {
        *guard = serialized;
    }
    if let Some(store) = KEYSTORE.get() {
        store.maybe_reload().await;
    }
    Ok(count)
}

/// One proxy request to record in the usage table shown in the Halogen panel.
pub struct UsageRecord<'a> {
    pub key_name: &'a str,
    pub method: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub allowed: bool,
    pub reason: Option<&'a str>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Called with a captured Laravel application context.
pub async fn record_usage(record: UsageRecord<'_>) -> laravel::Result<()> {
    let UsageRecord {
        key_name,
        method,
        host,
        port,
        allowed,
        reason,
        bytes_in,
        bytes_out,
    } = record;
    let key_id = if key_name == "public" {
        None
    } else {
        RelayKey::query()
            .filter(RelayKey::name.eq(key_name))
            .first()
            .await?
            .map(|k| k.id)
    };
    create!(RelayUsage {
        relay_key_id: key_id,
        key_name,
        method,
        host,
        port: port as i64,
        allowed,
        reason,
        bytes_in: bytes_in as i64,
        bytes_out: bytes_out as i64,
    })
    .await?;
    Ok(())
}

/// Record usage from proxy tasks that run outside the Laravel request context.
/// No-ops in standalone proxy tests where no application context exists.
pub async fn record_usage_if_context(record: UsageRecord<'_>) {
    let Some(ctx) = CONTEXT.get() else {
        return;
    };
    let owned = (
        record.key_name.to_owned(),
        record.method.to_owned(),
        record.host.to_owned(),
        record.port,
        record.allowed,
        record.reason.map(str::to_owned),
        record.bytes_in,
        record.bytes_out,
    );
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let _ = ctx
            .scope(async move {
                let (key_name, method, host, port, allowed, reason, bytes_in, bytes_out) = owned;
                if let Err(err) = record_usage(UsageRecord {
                    key_name: &key_name,
                    method: &method,
                    host: &host,
                    port,
                    allowed,
                    reason: reason.as_deref(),
                    bytes_in,
                    bytes_out,
                })
                .await
                {
                    tracing::debug!(error = %err, "failed to record relay usage");
                }
            })
            .await;
    });
}
