//! Configuration for the FastVPN public relay.
//!
//! Credentials never live in this file: the relay authenticates clients with
//! hashed API keys (`tokens.json`) and connects to a loopback-only upstream
//! proxy that holds the VPN login inside its own container.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

pub const DEFAULT_PUBLIC_LISTEN: &str = "0.0.0.0:18443";
pub const DEFAULT_LOCAL_LISTEN: &str = "127.0.0.1:18890";
pub const DEFAULT_ADMIN_LISTEN: &str = "127.0.0.1:18900";
pub const DEFAULT_UPSTREAM: &str = "127.0.0.1:18888";
pub const DEFAULT_ROTATE_URL: &str = "http://127.0.0.1:18889/rotate";
pub const DEFAULT_STATUS_URL: &str = "http://127.0.0.1:18889/status";
pub const DEFAULT_TOKENS_FILE: &str = "/etc/fastvpnrelay/tokens.json";
pub const DEFAULT_ADMIN_TOKEN_FILE: &str = "/etc/fastvpnrelay/admin.token";
pub const DEFAULT_CERT: &str = "/var/lib/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/relay.asepharyana.my.id/relay.asepharyana.my.id.crt";
pub const DEFAULT_KEY: &str = "/var/lib/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/relay.asepharyana.my.id/relay.asepharyana.my.id.key";

/// Server configuration, loaded from TOML with environment overrides.
#[derive(Clone, Debug)]
pub struct Config {
    pub public_listen: SocketAddr,
    pub local_listen: SocketAddr,
    pub admin_listen: SocketAddr,
    pub upstream: SocketAddr,
    /// Optional credentials for the upstream proxy; only injected on the
    /// loopback hop, never accepted from or disclosed to public clients.
    pub upstream_auth: Option<(String, String)>,
    pub rotate_url: String,
    pub status_url: String,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub tokens_file: PathBuf,
    pub admin_token_file: PathBuf,
    pub default_rpm: u32,
    pub default_max_concurrent: usize,
    pub max_header_bytes: usize,
    pub connect_timeout_secs: u64,
    pub upstream_connect_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub auto_rotate: bool,
    pub rotate_cooldown_secs: u64,
    pub allowed_ports: Option<Vec<u16>>,
    pub blocked_ports: Vec<u16>,
    /// Allow private destinations (tests / trusted LAN deployments only).
    pub allow_private_targets: bool,
    /// Allow unauthenticated public proxy requests (rate-limited globally by bandwidth).
    pub public_no_auth: bool,
    /// Global combined bandwidth cap (bytes/sec) shared across all unauthenticated clients.
    pub public_bandwidth_bytes_per_sec: u64,
    pub max_concurrent_connections: usize,
}

#[derive(Debug, Deserialize, Default)]
struct ConfigFile {
    public_listen: Option<String>,
    local_listen: Option<String>,
    admin_listen: Option<String>,
    upstream: Option<String>,
    rotate_url: Option<String>,
    status_url: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tokens_file: Option<PathBuf>,
    admin_token_file: Option<PathBuf>,
    default_rpm: Option<u32>,
    default_max_concurrent: Option<usize>,
    max_header_bytes: Option<usize>,
    connect_timeout_secs: Option<u64>,
    upstream_connect_timeout_secs: Option<u64>,
    idle_timeout_secs: Option<u64>,
    auto_rotate: Option<bool>,
    rotate_cooldown_secs: Option<u64>,
    allowed_ports: Option<Vec<u16>>,
    blocked_ports: Option<Vec<u16>>,
    allow_private_targets: Option<bool>,
    public_no_auth: Option<bool>,
    public_bandwidth_bytes_per_sec: Option<u64>,
    max_concurrent_connections: Option<usize>,
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let path = path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("FASTVPNRELAY_CONFIG").map(PathBuf::from));
        let file = match path {
            Some(p) => toml::from_str::<ConfigFile>(
                &std::fs::read_to_string(&p).with_context(|| format!("reading config {}", p.display()))?,
            )
            .with_context(|| format!("parsing config {}", p.display()))?,
            None => ConfigFile::default(),
        };

        let upstream_auth = match (
            std::env::var("FASTVPNRELAY_UPSTREAM_USER").ok(),
            std::env::var("FASTVPNRELAY_UPSTREAM_PASS").ok(),
        ) {
            (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => Some((user, pass)),
            _ => None,
        };

        let cfg = Self {
            public_listen: env_or(
                "FASTVPNRELAY_PUBLIC_LISTEN",
                file.public_listen.as_deref(),
                DEFAULT_PUBLIC_LISTEN,
            )
            .parse()?,
            local_listen: env_or(
                "FASTVPNRELAY_LOCAL_LISTEN",
                file.local_listen.as_deref(),
                DEFAULT_LOCAL_LISTEN,
            )
            .parse()?,
            admin_listen: env_or(
                "FASTVPNRELAY_ADMIN_LISTEN",
                file.admin_listen.as_deref(),
                DEFAULT_ADMIN_LISTEN,
            )
            .parse()?,
            upstream: env_or("FASTVPNRELAY_UPSTREAM", file.upstream.as_deref(), DEFAULT_UPSTREAM).parse()?,
            upstream_auth,
            rotate_url: env_or(
                "FASTVPNRELAY_ROTATE_URL",
                file.rotate_url.as_deref(),
                DEFAULT_ROTATE_URL,
            ),
            status_url: env_or(
                "FASTVPNRELAY_STATUS_URL",
                file.status_url.as_deref(),
                DEFAULT_STATUS_URL,
            ),
            tls_cert: env_path("FASTVPNRELAY_TLS_CERT", file.tls_cert.as_deref(), DEFAULT_CERT),
            tls_key: env_path("FASTVPNRELAY_TLS_KEY", file.tls_key.as_deref(), DEFAULT_KEY),
            tokens_file: env_path(
                "FASTVPNRELAY_TOKENS_FILE",
                file.tokens_file.as_deref(),
                DEFAULT_TOKENS_FILE,
            ),
            admin_token_file: env_path(
                "FASTVPNRELAY_ADMIN_TOKEN_FILE",
                file.admin_token_file.as_deref(),
                DEFAULT_ADMIN_TOKEN_FILE,
            ),
            default_rpm: env_num("FASTVPNRELAY_DEFAULT_RPM", file.default_rpm, 60)?,
            default_max_concurrent: env_num("FASTVPNRELAY_DEFAULT_MAX_CONCURRENT", file.default_max_concurrent, 16)?,
            max_header_bytes: env_num("FASTVPNRELAY_MAX_HEADER_BYTES", file.max_header_bytes, 65_536)?,
            connect_timeout_secs: env_num("FASTVPNRELAY_CONNECT_TIMEOUT_SECS", file.connect_timeout_secs, 15)?,
            upstream_connect_timeout_secs: env_num(
                "FASTVPNRELAY_UPSTREAM_CONNECT_TIMEOUT_SECS",
                file.upstream_connect_timeout_secs,
                12,
            )?,
            idle_timeout_secs: env_num("FASTVPNRELAY_IDLE_TIMEOUT_SECS", file.idle_timeout_secs, 300)?,
            auto_rotate: env_bool("FASTVPNRELAY_AUTO_ROTATE", file.auto_rotate, false)?,
            rotate_cooldown_secs: env_num("FASTVPNRELAY_ROTATE_COOLDOWN_SECS", file.rotate_cooldown_secs, 5)?,
            allowed_ports: file.allowed_ports,
            blocked_ports: file
                .blocked_ports
                .unwrap_or_else(|| vec![22, 23, 25, 110, 143, 465, 587, 993, 995, 3306, 5432, 6379]),
            allow_private_targets: env_bool("FASTVPNRELAY_ALLOW_PRIVATE_TARGETS", file.allow_private_targets, false)?,
            public_no_auth: env_bool("FASTVPNRELAY_PUBLIC_NO_AUTH", file.public_no_auth, true)?,
            public_bandwidth_bytes_per_sec: env_num(
                "FASTVPNRELAY_PUBLIC_BANDWIDTH_BPS",
                file.public_bandwidth_bytes_per_sec,
                524_288,
            )?,
            max_concurrent_connections: env_num(
                "FASTVPNRELAY_MAX_CONCURRENT_CONNECTIONS",
                file.max_concurrent_connections,
                512,
            )?,
        };
        Ok(cfg)
    }
}

fn env_or(env: &str, file: Option<&str>, default: &str) -> String {
    std::env::var(env)
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| file.map(str::to_string))
        .unwrap_or_else(|| default.to_string())
}

fn env_path(env: &str, file: Option<&Path>, default: &str) -> PathBuf {
    std::env::var_os(env)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| file.map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(default))
}

fn env_num<T>(env: &str, file: Option<T>, default: T) -> Result<T>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    match std::env::var(env) {
        Ok(s) if !s.is_empty() => s.parse().with_context(|| format!("invalid {env}={s}")),
        _ => Ok(file.unwrap_or(default)),
    }
}

fn env_bool(env: &str, file: Option<bool>, default: bool) -> Result<bool> {
    match std::env::var(env) {
        Ok(s) if !s.is_empty() => match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => anyhow::bail!("invalid {env}={s}"),
        },
        _ => Ok(file.unwrap_or(default)),
    }
}
