//! Configuration for the FastVPN public relay (pure native Rust VPN egress).
//!
//! No external Gluetun container or watchdog sidecar is used. Both OpenVPN
//! (`.ovpn`) and WireGuard (`.conf`) are executed in-process in pure Rust over
//! a shared `smoltcp` userspace TCP/IP stack.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

pub const DEFAULT_PUBLIC_LISTEN: &str = "0.0.0.0:18443";
pub const DEFAULT_LOCAL_LISTEN: &str = "127.0.0.1:18890";
pub const DEFAULT_ADMIN_LISTEN: &str = "127.0.0.1:18900";
pub const DEFAULT_VPN_PROFILES_DIR: &str = "/etc/fastvpnrelay/profiles";
pub const DEFAULT_VPN_AUTH_FILE: &str = "/etc/fastvpnrelay/vpn.auth";
pub const DEFAULT_TOKENS_FILE: &str = "/etc/fastvpnrelay/tokens.json";
pub const DEFAULT_ADMIN_TOKEN_FILE: &str = "/etc/fastvpnrelay/admin.token";
pub const DEFAULT_CERT: &str = "/var/lib/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/relay.asepharyana.my.id/relay.asepharyana.my.id.crt";
pub const DEFAULT_KEY: &str = "/var/lib/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/relay.asepharyana.my.id/relay.asepharyana.my.id.key";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum VpnProtocol {
    #[default]
    OpenVpn,
    WireGuard,
}

impl VpnProtocol {
    fn from_str_lossy(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openvpn" | "ovpn" => Ok(Self::OpenVpn),
            "wireguard" | "wg" => Ok(Self::WireGuard),
            other => anyhow::bail!("invalid vpn_protocol '{other}' (expected 'openvpn' or 'wireguard')"),
        }
    }
}

/// Server configuration, loaded from TOML with environment overrides.
#[derive(Clone, Debug)]
pub struct Config {
    pub public_listen: SocketAddr,
    pub local_listen: SocketAddr,
    pub admin_listen: SocketAddr,
    pub vpn_protocol: VpnProtocol,
    pub vpn_profiles_dir: PathBuf,
    pub vpn_profile: Option<String>,
    pub vpn_auth_file: Option<PathBuf>,
    /// Optional OpenVPN credentials loaded from env (`FASTVPNRELAY_VPN_USER`/`PASS`)
    /// or `vpn_auth_file` (two-line file: username, password). Never exposed to clients.
    pub vpn_credentials: Option<(String, String)>,
    pub vpn_mtu: Option<usize>,
    pub vpn_connect_timeout_secs: u64,
    pub vpn_allowed_regions: Vec<String>,
    pub vpn_blocked_regions: Vec<String>,
    pub vpn_exclude_virtual: bool,
    pub vpn_prefer_fastest: bool,
    pub vpn_warm_pool_size: usize,
    pub vpn_probe_timeout_secs: u64,
    pub vpn_latency_refresh_secs: u64,
    pub vpn_dns_over_tunnel: bool,
    pub relay_secret: Option<String>,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub tokens_file: PathBuf,
    pub admin_token_file: PathBuf,
    pub default_rpm: u32,
    pub default_max_concurrent: usize,
    pub max_header_bytes: usize,
    pub connect_timeout_secs: u64,
    pub tunnel_connect_timeout_secs: u64,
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
    vpn_protocol: Option<VpnProtocol>,
    vpn_profiles_dir: Option<PathBuf>,
    vpn_profile: Option<String>,
    vpn_auth_file: Option<PathBuf>,
    vpn_mtu: Option<usize>,
    vpn_connect_timeout_secs: Option<u64>,
    vpn_allowed_regions: Option<Vec<String>>,
    vpn_blocked_regions: Option<Vec<String>>,
    vpn_exclude_virtual: Option<bool>,
    vpn_prefer_fastest: Option<bool>,
    vpn_warm_pool_size: Option<usize>,
    vpn_probe_timeout_secs: Option<u64>,
    vpn_latency_refresh_secs: Option<u64>,
    vpn_dns_over_tunnel: Option<bool>,
    relay_secret: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tokens_file: Option<PathBuf>,
    admin_token_file: Option<PathBuf>,
    default_rpm: Option<u32>,
    default_max_concurrent: Option<usize>,
    max_header_bytes: Option<usize>,
    connect_timeout_secs: Option<u64>,
    tunnel_connect_timeout_secs: Option<u64>,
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

        let vpn_protocol = match std::env::var("FASTVPNRELAY_VPN_PROTOCOL") {
            Ok(s) if !s.is_empty() => VpnProtocol::from_str_lossy(&s)?,
            _ => file.vpn_protocol.unwrap_or_default(),
        };
        let vpn_auth_file = file
            .vpn_auth_file
            .clone()
            .or_else(|| std::env::var_os("FASTVPNRELAY_VPN_AUTH_FILE").map(PathBuf::from))
            .or_else(|| Some(PathBuf::from(DEFAULT_VPN_AUTH_FILE)));
        let vpn_credentials = load_vpn_credentials(vpn_auth_file.as_deref());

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
            vpn_protocol,
            vpn_profiles_dir: env_path(
                "FASTVPNRELAY_VPN_PROFILES_DIR",
                file.vpn_profiles_dir.as_deref(),
                DEFAULT_VPN_PROFILES_DIR,
            ),
            vpn_profile: std::env::var("FASTVPNRELAY_VPN_PROFILE")
                .ok()
                .filter(|s| !s.is_empty())
                .or(file.vpn_profile),
            vpn_auth_file,
            vpn_credentials,
            vpn_mtu: match std::env::var("FASTVPNRELAY_VPN_MTU") {
                Ok(s) if !s.is_empty() => Some(s.parse().context("invalid FASTVPNRELAY_VPN_MTU")?),
                _ => file.vpn_mtu,
            },
            vpn_connect_timeout_secs: env_num(
                "FASTVPNRELAY_VPN_CONNECT_TIMEOUT_SECS",
                file.vpn_connect_timeout_secs,
                20,
            )?,
            vpn_allowed_regions: env_region_list("FASTVPNRELAY_VPN_ALLOWED_REGIONS", file.vpn_allowed_regions),
            vpn_blocked_regions: env_region_list("FASTVPNRELAY_VPN_BLOCKED_REGIONS", file.vpn_blocked_regions),
            vpn_exclude_virtual: env_bool("FASTVPNRELAY_VPN_EXCLUDE_VIRTUAL", file.vpn_exclude_virtual, false)?,
            vpn_prefer_fastest: env_bool("FASTVPNRELAY_VPN_PREFER_FASTEST", file.vpn_prefer_fastest, true)?,
            vpn_warm_pool_size: env_num("FASTVPNRELAY_VPN_WARM_POOL_SIZE", file.vpn_warm_pool_size, 3)?.max(1),
            vpn_probe_timeout_secs: env_num("FASTVPNRELAY_VPN_PROBE_TIMEOUT_SECS", file.vpn_probe_timeout_secs, 3)?,
            vpn_latency_refresh_secs: env_num(
                "FASTVPNRELAY_VPN_LATENCY_REFRESH_SECS",
                file.vpn_latency_refresh_secs,
                300,
            )?,
            vpn_dns_over_tunnel: env_bool("FASTVPNRELAY_VPN_DNS_OVER_TUNNEL", file.vpn_dns_over_tunnel, true)?,
            relay_secret: std::env::var("FASTVPNRELAY_RELAY_SECRET")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| file.relay_secret.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())),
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
            tunnel_connect_timeout_secs: env_num(
                "FASTVPNRELAY_TUNNEL_CONNECT_TIMEOUT_SECS",
                file.tunnel_connect_timeout_secs,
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

fn load_vpn_credentials(auth_file: Option<&Path>) -> Option<(String, String)> {
    if let (Ok(user), Ok(pass)) = (
        std::env::var("FASTVPNRELAY_VPN_USER"),
        std::env::var("FASTVPNRELAY_VPN_PASS"),
    ) && !user.is_empty()
        && !pass.is_empty()
    {
        return Some((user, pass));
    }
    let path = auth_file?;
    let content = std::fs::read_to_string(path).ok()?;
    let mut lines = content.lines().map(str::trim).filter(|l| !l.is_empty());
    let user = lines.next()?.to_owned();
    let pass = lines.next()?.to_owned();
    Some((user, pass))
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

fn normalize_regions(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let code = item.trim().to_ascii_uppercase();
        if !code.is_empty() && !out.contains(&code) {
            out.push(code);
        }
    }
    out
}

fn env_region_list(env: &str, file: Option<Vec<String>>) -> Vec<String> {
    match std::env::var(env) {
        Ok(s) if !s.trim().is_empty() => normalize_regions(s.split(',').map(str::to_owned)),
        _ => normalize_regions(file.unwrap_or_default()),
    }
}
