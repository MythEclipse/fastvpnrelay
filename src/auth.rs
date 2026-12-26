//! API key storage and proxy authentication.
//!
//! Public clients authenticate with relay tokens (never with the VPN
//! credentials). Only SHA-256 hashes of tokens are written to disk; the raw
//! token is printed once when created and can be revoked at any time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyRecord {
    pub name: String,
    /// Hex-encoded SHA-256 of the raw token.
    pub token_hash: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub rpm: Option<u32>,
    pub max_concurrent: Option<usize>,
    pub created_at: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TokenFile {
    #[serde(default)]
    pub keys: Vec<KeyRecord>,
}

impl TokenFile {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw)
                .with_context(|| format!("parsing tokens file {}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err).with_context(|| format!("reading tokens file {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path.parent().unwrap_or_else(|| Path::new("/"));
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        let json = serde_json::to_string_pretty(self)?;
        // Write via a temp file in the same directory and rename so a crash
        // cannot leave a half-written token store.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, format!("{json}\n"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

pub fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

/// Generate a high-entropy relay token (256 bits of CSPRNG output, base64url).
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!(
        "fvr_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

pub fn create_key(
    path: &Path,
    name: &str,
    rpm: Option<u32>,
    max_concurrent: Option<usize>,
) -> Result<String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("key name must contain only letters, digits, '-' or '_'");
    }
    let mut file = TokenFile::load(path)?;
    if file.keys.iter().any(|k| k.name == name) {
        bail!("key '{name}' already exists (revoke it first)");
    }
    let token = generate_token();
    file.keys.push(KeyRecord {
        name: name.to_string(),
        token_hash: hash_token(&token),
        enabled: true,
        rpm,
        max_concurrent,
        created_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    });
    file.save(path)?;
    Ok(token)
}

pub fn revoke_key(path: &Path, name: &str) -> Result<()> {
    let mut file = TokenFile::load(path)?;
    let before = file.keys.len();
    file.keys.retain(|k| k.name != name);
    if file.keys.len() == before {
        bail!("key '{name}' not found");
    }
    file.save(path)
}

/// Extract a bearer token from `Proxy-Authorization` (Basic or Bearer) or
/// `Authorization: Bearer`. Returns None for absent or malformed headers.
pub fn extract_token(headers: &[httparse::Header<'_>]) -> Option<String> {
    for header in headers {
        if !header.name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let value = std::str::from_utf8(header.value).ok()?.trim();
        if let Some(rest) = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
        {
            return Some(rest.trim().to_string());
        }
        if let Some(rest) = value
            .strip_prefix("Basic ")
            .or_else(|| value.strip_prefix("basic "))
        {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(rest.trim())
                .ok()?;
            let text = String::from_utf8(decoded).ok()?;
            // Basic format is user:token; the username is a label and ignored.
            let (_, token) = text.split_once(':')?;
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    // Fallback for clients that send Authorization: Bearer on proxy requests.
    for header in headers {
        if header.name.eq_ignore_ascii_case("authorization") {
            let value = std::str::from_utf8(header.value).ok()?.trim();
            if let Some(rest) = value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
            {
                let token = rest.trim();
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct RateConfig {
    pub rpm: u32,
    pub max_concurrent: usize,
}

#[derive(Debug)]
struct KeyState {
    record: KeyRecord,
    window_start: Instant,
    used: u32,
    active: usize,
    rate: RateConfig,
}

/// Hot-reloadable key store with per-key rate limiting and concurrency caps.
pub struct KeyStore {
    path: PathBuf,
    default_rate: RateConfig,
    state: Arc<Mutex<StoreState>>,
}

#[derive(Debug)]
struct StoreState {
    keys: HashMap<String, KeyState>,
    modified: Option<SystemTime>,
}

impl KeyStore {
    pub fn load(path: PathBuf, default_rate: RateConfig) -> Result<Arc<Self>> {
        let file = TokenFile::load(&path)?;
        let modified = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok());
        let mut keys = HashMap::new();
        for record in file.keys {
            if !record.enabled {
                continue;
            }
            let rate = RateConfig {
                rpm: record.rpm.unwrap_or(default_rate.rpm).max(1),
                max_concurrent: record
                    .max_concurrent
                    .unwrap_or(default_rate.max_concurrent)
                    .max(1),
            };
            keys.insert(
                record.token_hash.clone(),
                KeyState {
                    record,
                    window_start: Instant::now(),
                    used: 0,
                    active: 0,
                    rate,
                },
            );
        }
        Ok(Arc::new(Self {
            path,
            default_rate,
            state: Arc::new(Mutex::new(StoreState { keys, modified })),
        }))
    }

    /// Reload from disk if the file changed. Revoked keys disappear immediately;
    /// existing keys keep their rate-limit windows.
    pub async fn maybe_reload(&self) {
        let modified = std::fs::metadata(&self.path)
            .ok()
            .and_then(|m| m.modified().ok());
        let mut state = self.state.lock().await;
        if modified == state.modified {
            return;
        }
        match TokenFile::load(&self.path) {
            Ok(file) => {
                let mut next = HashMap::new();
                for record in file.keys {
                    if !record.enabled {
                        continue;
                    }
                    let rate = RateConfig {
                        rpm: record.rpm.unwrap_or(self.default_rate.rpm).max(1),
                        max_concurrent: record
                            .max_concurrent
                            .unwrap_or(self.default_rate.max_concurrent)
                            .max(1),
                    };
                    let existing = state.keys.remove(&record.token_hash);
                    next.insert(
                        record.token_hash.clone(),
                        KeyState {
                            record,
                            window_start: existing
                                .as_ref()
                                .map(|e| e.window_start)
                                .unwrap_or_else(Instant::now),
                            used: existing.as_ref().map(|e| e.used).unwrap_or(0),
                            active: existing.as_ref().map(|e| e.active).unwrap_or(0),
                            rate,
                        },
                    );
                }
                state.keys = next;
                state.modified = modified;
                tracing::info!(keys = state.keys.len(), "reloaded API keys");
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to reload API keys; keeping previous set");
                state.modified = modified;
            }
        }
    }

    pub async fn key_count(&self) -> usize {
        self.state.lock().await.keys.len()
    }

    /// Authenticate and consume one request slot. Returns the matched key name
    /// and an RAII guard releasing the concurrency slot on drop.
    pub async fn authorize(
        &self,
        token: &str,
        global: Arc<Semaphore>,
    ) -> Result<Authorized, AuthError> {
        // Always scan all keys so comparison time does not depend on which key matched.
        let digest = Sha256::digest(token.as_bytes());
        let mut state = self.state.lock().await;
        let mut matched: Option<String> = None;
        for (hash, key) in &state.keys {
            let a = hex::decode(hash).unwrap_or_default();
            if bool::from(a.as_slice().ct_eq(digest.as_slice())) {
                matched = Some(key.record.name.clone());
            }
        }
        let Some(name) = matched else {
            return Err(AuthError::Unauthorized);
        };
        // HashMap lookup is safe now; re-check the same hash under the lock.
        let key_hash = hash_token(token);
        let key = state
            .keys
            .get_mut(&key_hash)
            .ok_or(AuthError::Unauthorized)?;

        let now = Instant::now();
        if now.duration_since(key.window_start) >= Duration::from_secs(60) {
            key.window_start = now;
            key.used = 0;
        }
        if key.used >= key.rate.rpm {
            return Err(AuthError::RateLimited {
                retry_after_secs: 60,
            });
        }
        if key.active >= key.rate.max_concurrent {
            return Err(AuthError::RateLimited {
                retry_after_secs: 5,
            });
        }
        // Acquire the global slot without holding the key-store mutex.
        let permit = global
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthError::RateLimited {
                retry_after_secs: 5,
            })?;
        key.used += 1;
        key.active += 1;
        Ok(Authorized {
            store: Arc::clone(&self.state),
            key_hash,
            name,
            _global_permit: permit,
        })
    }
}

#[derive(Debug)]
pub struct Authorized {
    store: Arc<Mutex<StoreState>>,
    key_hash: String,
    pub name: String,
    _global_permit: OwnedSemaphorePermit,
}

impl Drop for Authorized {
    fn drop(&mut self) {
        let store = self.store.clone();
        let key_hash = self.key_hash.clone();
        // Sync drop: release the per-key concurrency slot deterministically.
        if let Ok(mut state) = store.try_lock() {
            if let Some(key) = state.keys.get_mut(&key_hash) {
                key.active = key.active.saturating_sub(1);
            }
        } else {
            tokio::spawn(async move {
                let mut state = store.lock().await;
                if let Some(key) = state.keys.get_mut(&key_hash) {
                    key.active = key.active.saturating_sub(1);
                }
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    Unauthorized,
    RateLimited { retry_after_secs: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_unique_and_hashed() {
        let a = generate_token();
        let b = generate_token();
        assert_ne!(a, b);
        assert!(a.starts_with("fvr_"));
        assert_eq!(hash_token(&a).len(), 64);
    }

    #[test]
    fn basic_auth_extracts_password_as_token() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("relay:fvr_secret");
        let raw = format!("Basic {encoded}");
        let headers = [httparse::Header {
            name: "Proxy-Authorization",
            value: raw.as_bytes(),
        }];
        assert_eq!(extract_token(&headers).as_deref(), Some("fvr_secret"));
    }

    #[test]
    fn bearer_auth_works() {
        let raw = "Bearer fvr_another";
        let headers = [httparse::Header {
            name: "Proxy-Authorization",
            value: raw.as_bytes(),
        }];
        assert_eq!(extract_token(&headers).as_deref(), Some("fvr_another"));
    }

    #[test]
    fn malformed_basic_is_rejected() {
        let raw = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("nocolon")
        );
        let headers = [httparse::Header {
            name: "Proxy-Authorization",
            value: raw.as_bytes(),
        }];
        assert_eq!(extract_token(&headers), None);
    }

    #[tokio::test]
    async fn create_revoke_and_authorize() {
        let dir = std::env::temp_dir().join(format!("fvr-test-{}", std::process::id()));
        let path = dir.join("tokens.json");
        let _ = std::fs::remove_dir_all(&dir);
        let token = create_key(&path, "alice", Some(2), Some(1)).unwrap();
        let store = KeyStore::load(
            path.clone(),
            RateConfig {
                rpm: 60,
                max_concurrent: 8,
            },
        )
        .unwrap();
        let global = Arc::new(Semaphore::new(16));
        let a = store.authorize(&token, global.clone()).await.unwrap();
        assert_eq!(a.name, "alice");
        assert_eq!(
            store.authorize(&token, global.clone()).await.unwrap_err(),
            AuthError::RateLimited {
                retry_after_secs: 5
            }
        );
        drop(a);
        let b = store.authorize(&token, global.clone()).await.unwrap();
        assert_eq!(b.name, "alice");
        assert_eq!(
            store.authorize(&token, global.clone()).await.unwrap_err(),
            AuthError::RateLimited {
                retry_after_secs: 60
            }
        );
        drop(b);
        revoke_key(&path, "alice").unwrap();
        store.maybe_reload().await;
        assert_eq!(
            store.authorize(&token, global).await.unwrap_err(),
            AuthError::Unauthorized
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
