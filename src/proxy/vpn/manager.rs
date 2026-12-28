//! Native Rust VPN lifecycle manager: profile discovery, round-robin rotation,
//! cooldown gating, in-flight deduplication, and health/exit-IP tracking.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock, watch};

use crate::proxy::config::{Config, VpnProtocol};
use crate::proxy::vpn::openvpn::OpenVpnTunnel;
use crate::proxy::vpn::openvpn::config::OvpnProfile;
use crate::proxy::vpn::wireguard::{WireGuardProfile, WireGuardTunnel};
use crate::proxy::vpn::{ActiveTunnel, EgressDialer, VpnStream};

const MAX_ROTATION_HISTORY: usize = 50;

#[derive(Clone, Debug, Serialize)]
pub struct RotationRecord {
    pub ts: String,
    pub reason: String,
    pub old_profile: Option<String>,
    pub new_profile: Option<String>,
    pub old_ip: Option<String>,
    pub new_ip: Option<String>,
}

struct RotationState {
    last_rotated: Option<Instant>,
    last_rotated_unix: Option<u64>,
    current_index: usize,
    inflight: Option<(watch::Sender<bool>, watch::Receiver<bool>)>,
}

struct InflightGuard {
    state: Arc<Mutex<RotationState>>,
    tx: Option<watch::Sender<bool>>,
    active: bool,
}

impl InflightGuard {
    async fn finish(&mut self, succeeded: bool) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut state = self.state.lock().await;
        if succeeded {
            state.last_rotated = Some(Instant::now());
            state.last_rotated_unix = Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        }
        state.inflight = None;
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let tx = self.tx.take();
        if let Ok(mut state) = self.state.try_lock() {
            state.inflight = None;
            if let Some(tx) = tx {
                let _ = tx.send(true);
            }
        } else {
            let state_arc = Arc::clone(&self.state);
            tokio::spawn(async move {
                let mut state = state_arc.lock().await;
                state.inflight = None;
                if let Some(tx) = tx {
                    let _ = tx.send(true);
                }
            });
        }
    }
}

pub struct VpnManager {
    cfg: Arc<Config>,
    profiles: RwLock<Vec<PathBuf>>,
    active: Arc<RwLock<Option<ActiveTunnel>>>,
    exit_ip: RwLock<Option<String>>,
    host_ip: RwLock<Option<String>>,
    rotations: Mutex<VecDeque<RotationRecord>>,
    rotation_state: Arc<Mutex<RotationState>>,
    proxy_failures: AtomicU64,
    cooldown: Duration,
    /// Per-region tunnel pool, lazily built on first use of each region.
    /// Dialing through one of these tunnels never touches the globally active
    /// tunnel (`active`), so a region selection applies per-request only.
    region_tunnels: RwLock<HashMap<String, ActiveTunnel>>,
}

impl VpnManager {
    pub fn new(cfg: Arc<Config>) -> Arc<Self> {
        let profiles = discover_profiles(&cfg.vpn_profiles_dir, cfg.vpn_protocol);
        let cooldown = Duration::from_secs(cfg.rotate_cooldown_secs.max(1));
        Arc::new(Self {
            cfg,
            profiles: RwLock::new(profiles),
            active: Arc::new(RwLock::new(None)),
            exit_ip: RwLock::new(None),
            host_ip: RwLock::new(None),
            rotations: Mutex::new(VecDeque::with_capacity(MAX_ROTATION_HISTORY)),
            rotation_state: Arc::new(Mutex::new(RotationState {
                last_rotated: None,
                last_rotated_unix: None,
                current_index: 0,
                inflight: None,
            })),
            proxy_failures: AtomicU64::new(0),
            cooldown,
            region_tunnels: RwLock::new(HashMap::new()),
        })
    }

    /// Connect the initial VPN profile in the background so the HTTP/admin panel
    /// boots immediately without blocking on a slow remote handshake.
    pub fn start_background(self: &Arc<Self>) {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let initial = mgr.cfg.vpn_profile.as_deref();
            if let Err(err) = mgr.connect_initial(initial).await {
                tracing::warn!(
                    protocol = mgr.protocol(),
                    dir = %mgr.cfg.vpn_profiles_dir.display(),
                    error = %err,
                    "initial native VPN connection failed; monitor will retry"
                );
            }
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let needs_reconnect = {
                    let guard = mgr.active.read().await;
                    !guard.as_ref().is_some_and(ActiveTunnel::is_alive)
                };
                if needs_reconnect {
                    tracing::warn!(
                        protocol = mgr.protocol(),
                        "native VPN tunnel not alive; auto-reconnecting"
                    );
                    if let Err(err) = mgr.rotate_manual("auto_reconnect", true).await {
                        tracing::warn!(error = %err, "auto-reconnect attempt failed");
                    }
                }
            }
        });
    }

    async fn connect_initial(&self, preferred: Option<&str>) -> Result<()> {
        let profiles = self.refresh_profiles().await;
        if profiles.is_empty() {
            bail!(
                "no {} profiles found in {}",
                profile_extension(self.cfg.vpn_protocol),
                self.cfg.vpn_profiles_dir.display()
            );
        }
        let idx = preferred
            .and_then(|name| {
                profiles
                    .iter()
                    .position(|p| p.file_name().and_then(|n| n.to_str()) == Some(name))
            })
            .unwrap_or(0);
        let path = profiles[idx].clone();
        let tunnel = self.connect_profile(&path).await?;
        let probed_ip = tunnel.netstack.probe_exit_ip().await.ok();
        {
            let mut state = self.rotation_state.lock().await;
            state.current_index = idx;
        }
        *self.exit_ip.write().await = probed_ip;
        *self.active.write().await = Some(tunnel);
        Ok(())
    }

    async fn refresh_profiles(&self) -> Vec<PathBuf> {
        let all = discover_profiles(&self.cfg.vpn_profiles_dir, self.cfg.vpn_protocol);
        let filtered = filter_profiles(
            all,
            &self.cfg.vpn_allowed_regions,
            &self.cfg.vpn_blocked_regions,
            self.cfg.vpn_exclude_virtual,
        );
        *self.profiles.write().await = filtered.clone();
        filtered
    }

    async fn connect_profile(&self, path: &Path) -> Result<ActiveTunnel> {
        let timeout = Duration::from_secs(self.cfg.vpn_connect_timeout_secs.max(5));
        match self.cfg.vpn_protocol {
            VpnProtocol::WireGuard => {
                let profile = WireGuardProfile::from_file(path)?;
                tracing::info!(profile = %profile.name, endpoint = %profile.endpoint, "connecting native WireGuard tunnel");
                WireGuardTunnel::connect(&profile, self.cfg.vpn_mtu, timeout).await
            }
            VpnProtocol::OpenVpn => {
                let profile = OvpnProfile::from_file(path)?;
                tracing::info!(profile = %profile.name, remotes = profile.remotes.len(), "connecting native OpenVPN tunnel");
                OpenVpnTunnel::connect(&profile, self.cfg.vpn_credentials.as_ref(), self.cfg.vpn_mtu, timeout).await
            }
        }
    }

    async fn perform_rotation(&self, reason: &str) -> Result<()> {
        let profiles = self.refresh_profiles().await;
        if profiles.is_empty() {
            bail!(
                "no {} profiles found in {}",
                profile_extension(self.cfg.vpn_protocol),
                self.cfg.vpn_profiles_dir.display()
            );
        }
        let next_idx = {
            let state = self.rotation_state.lock().await;
            (state.current_index + 1) % profiles.len()
        };
        let path = profiles[next_idx].clone();
        let new_tunnel = self.connect_profile(&path).await?;
        let new_ip = new_tunnel.netstack.probe_exit_ip().await.ok();
        let new_profile = new_tunnel.profile.clone();

        let old_ip = self.exit_ip.read().await.clone();
        let old_profile = {
            let mut active = self.active.write().await;
            let prev = active.replace(new_tunnel);
            if let Some(old) = &prev {
                let name = old.profile.clone();
                old.shutdown();
                Some(name)
            } else {
                None
            }
        };
        *self.exit_ip.write().await = new_ip.clone();
        {
            let mut state = self.rotation_state.lock().await;
            state.current_index = next_idx;
        }
        let mut history = self.rotations.lock().await;
        if history.len() >= MAX_ROTATION_HISTORY {
            history.pop_front();
        }
        history.push_back(RotationRecord {
            ts: Utc::now().to_rfc3339(),
            reason: reason.to_owned(),
            old_profile,
            new_profile: Some(new_profile),
            old_ip,
            new_ip,
        });
        Ok(())
    }
}

impl EgressDialer for VpnManager {
    fn dial(&self, target: SocketAddr) -> Pin<Box<dyn Future<Output = Result<VpnStream>> + Send + '_>> {
        let timeout = Duration::from_secs(self.cfg.tunnel_connect_timeout_secs.max(1));
        Box::pin(async move {
            let netstack = {
                let guard = self.active.read().await;
                guard
                    .as_ref()
                    .filter(|t| t.is_alive())
                    .map(|t| t.netstack.clone())
                    .context("native VPN tunnel is not connected")?
            };
            match netstack.connect(target, timeout).await {
                Ok(stream) => Ok(Box::new(stream) as VpnStream),
                Err(err) => {
                    self.proxy_failures.fetch_add(1, Ordering::Relaxed);
                    Err(err)
                }
            }
        })
    }

    fn wait_if_rotating(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let rx = {
                let state = self.rotation_state.lock().await;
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
        })
    }

    fn rotate(&self, reason: &str, force: bool) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let reason = reason.to_owned();
        Box::pin(async move {
            if !self.cfg.auto_rotate && !force {
                return Ok(false);
            }
            self.rotate_manual(&reason, force).await
        })
    }

    fn rotate_manual(
        &self,
        reason: &str,
        bypass_cooldown: bool,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let reason = reason.to_owned();
        Box::pin(async move {
            let (waiter, tx) = {
                let mut state = self.rotation_state.lock().await;
                if !bypass_cooldown
                    && let Some(at) = state.last_rotated
                    && at.elapsed() < self.cooldown
                {
                    return Ok(false);
                }
                if let Some((_, rx)) = &state.inflight {
                    (Some(rx.clone()), None)
                } else {
                    let (tx, rx) = watch::channel(false);
                    state.inflight = Some((tx.clone(), rx));
                    (None, Some(tx))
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
            let Some(tx) = tx else {
                return Ok(false);
            };
            let mut guard = InflightGuard {
                state: Arc::clone(&self.rotation_state),
                tx: Some(tx),
                active: true,
            };
            let result = self.perform_rotation(&reason).await;
            guard.finish(result.is_ok()).await;
            result?;
            Ok(true)
        })
    }

    fn dial_region(
        &self,
        region: &str,
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<VpnStream>> + Send + '_>> {
        let region = match normalize_region(Some(region)) {
            Some(code) => code,
            None => {
                return Box::pin(async { Err(anyhow::anyhow!("region is required")) });
            }
        };
        let cfg = Arc::clone(&self.cfg);
        let allowed = cfg.vpn_allowed_regions.clone();
        let blocked = cfg.vpn_blocked_regions.clone();
        let exclude_virtual = cfg.vpn_exclude_virtual;
        let profiles_dir = cfg.vpn_profiles_dir.clone();
        let protocol = cfg.vpn_protocol;
        let mgr = self;
        Box::pin(async move {
            let timeout = Duration::from_secs(cfg.tunnel_connect_timeout_secs.max(1));

            // Validation and profile selection are pure: nothing global is
            // touched here (no `active` or rotation state).
            //
            // Region policy is enforced directly rather than relying on
            // `filter_profiles`, whose zero-match fallback to all profiles is
            // fine for global rotation but would let an explicitly requested
            // region bypass an allow/block list.
            if !allowed.is_empty() && !allowed.iter().any(|a| a.eq_ignore_ascii_case(&region)) {
                bail!("no VPN profiles available for region {region}");
            }
            if blocked.iter().any(|b| b.eq_ignore_ascii_case(&region)) {
                bail!("no VPN profiles available for region {region}");
            }
            let all = discover_profiles(&profiles_dir, protocol);
            let profiles = match profiles_for_region(&all, Some(&region)) {
                Ok(p) => p,
                Err(err) => return Err(err),
            };
            if exclude_virtual && profiles.iter().all(|p| is_virtual_profile(p)) {
                bail!("no VPN profiles available for region {region}");
            }
            let profile = profiles.first().cloned().unwrap();

            // Reuse an existing live tunnel for this region, connecting lazily
            // on first use. Never wait on or mutate the global active tunnel.
            let existing = {
                let guard = mgr.region_tunnels.read().await;
                guard.get(&region).filter(|t| t.is_alive()).map(|t| t.netstack.clone())
            };
            if let Some(netstack) = existing {
                return Ok(Box::new(netstack.connect(target, timeout).await?) as VpnStream);
            }

            let tunnel = match mgr.connect_profile(&profile).await {
                Ok(t) => t,
                Err(err) => return Err(err),
            };
            let mut guard = mgr.region_tunnels.write().await;
            let netstack = match guard.entry(region) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    if entry.get().is_alive() {
                        // A concurrent dial for the same region won the race:
                        // keep its tunnel and shut down our duplicate.
                        let ns = entry.get().netstack.clone();
                        drop(guard);
                        tunnel.shutdown();
                        return Ok(Box::new(ns.connect(target, timeout).await?) as VpnStream);
                    }
                    entry.insert(tunnel);
                    entry.get().netstack.clone()
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let ns = tunnel.netstack.clone();
                    entry.insert(tunnel);
                    ns
                }
            };
            drop(guard);

            match netstack.connect(target, timeout).await {
                Ok(stream) => Ok(Box::new(stream) as VpnStream),
                Err(err) => {
                    mgr.proxy_failures.fetch_add(1, Ordering::Relaxed);
                    Err(err)
                }
            }
        })
    }

    fn status(&self) -> Pin<Box<dyn Future<Output = Value> + Send + '_>> {
        Box::pin(async move {
            let active = self.active.read().await;
            let healthy = active.as_ref().is_some_and(ActiveTunnel::is_alive);
            let profile = active.as_ref().map(|t| t.profile.clone());
            let local_ip = active.as_ref().map(|t| t.local_ip.to_string());
            drop(active);

            let profiles_available = self.profiles.read().await.len();
            let exit_ip = self.exit_ip.read().await.clone();
            let host_ip = self.host_ip.read().await.clone();
            let last_rotate_at = self.rotation_state.lock().await.last_rotated_unix;
            let rotations: Vec<RotationRecord> = self.rotations.lock().await.iter().cloned().collect();

            json!({
                "healthy": healthy,
                "protocol": self.protocol(),
                "profile": profile,
                "profiles_available": profiles_available,
                "allowed_regions": self.cfg.vpn_allowed_regions,
                "blocked_regions": self.cfg.vpn_blocked_regions,
                "exclude_virtual": self.cfg.vpn_exclude_virtual,
                "local_ip": local_ip,
                "exit_ip": exit_ip,
                "host_ip": host_ip,
                "proxy_failures": self.proxy_failures.load(Ordering::Relaxed),
                "last_rotate_at": last_rotate_at,
                "rotations": rotations,
            })
        })
    }

    fn cooldown_secs(&self) -> u64 {
        self.cooldown.as_secs()
    }

    fn auto_rotate_enabled(&self) -> bool {
        self.cfg.auto_rotate
    }

    fn protocol(&self) -> &'static str {
        match self.cfg.vpn_protocol {
            VpnProtocol::OpenVpn => "openvpn",
            VpnProtocol::WireGuard => "wireguard",
        }
    }
}

pub fn profile_extension(protocol: VpnProtocol) -> &'static str {
    match protocol {
        VpnProtocol::OpenVpn => "ovpn",
        VpnProtocol::WireGuard => "conf",
    }
}

pub fn discover_profiles(dir: &Path, protocol: VpnProtocol) -> Vec<PathBuf> {
    let ext = profile_extension(protocol);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case(ext))
        })
        .collect();
    paths.sort();
    paths
}

pub fn profile_region(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_str()?;
    let trimmed = stem
        .strip_prefix("NCVPN-")
        .or_else(|| stem.strip_prefix("ncvpn-"))
        .unwrap_or(stem);
    let code = trimmed.split(['-', '_', ' ']).next()?;
    if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(code.to_ascii_uppercase())
    } else {
        None
    }
}

fn normalize_region(region: Option<&str>) -> Option<String> {
    region
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .map(str::to_ascii_uppercase)
}

/// Whether a profile filename marks a virtual location (e.g. "Virtual").
fn is_virtual_profile(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("virtual")
}

fn profiles_for_region(profiles: &[PathBuf], region: Option<&str>) -> anyhow::Result<Vec<PathBuf>> {
    let Some(region) = region else {
        return Ok(profiles.to_vec());
    };
    let selected: Vec<_> = profiles
        .iter()
        .filter(|path| profile_region(path).as_deref() == Some(region))
        .cloned()
        .collect();
    if selected.is_empty() {
        bail!("no VPN profiles available for region {region}");
    }
    Ok(selected)
}

/// Filter VPN profiles by allowed regions, blocked regions, and virtual-location flag.
/// Falls back to the unfiltered list if the filter would remove every available profile.
pub fn filter_profiles(
    all: Vec<PathBuf>,
    allowed: &[String],
    blocked: &[String],
    exclude_virtual: bool,
) -> Vec<PathBuf> {
    if allowed.is_empty() && blocked.is_empty() && !exclude_virtual {
        return all;
    }
    let filtered: Vec<PathBuf> = all
        .iter()
        .filter(|path| {
            if exclude_virtual {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if name.contains("virtual") {
                    return false;
                }
            }
            let region = profile_region(path);
            if !allowed.is_empty() {
                let Some(ref code) = region else {
                    return false;
                };
                if !allowed.iter().any(|a| a.eq_ignore_ascii_case(code)) {
                    return false;
                }
            }
            if !blocked.is_empty()
                && let Some(ref code) = region
                && blocked.iter().any(|b| b.eq_ignore_ascii_case(code))
            {
                return false;
            }
            true
        })
        .cloned()
        .collect();
    if filtered.is_empty() && !all.is_empty() {
        tracing::warn!(
            total = all.len(),
            ?allowed,
            ?blocked,
            exclude_virtual,
            "VPN region filter matched zero profiles; falling back to all profiles"
        );
        return all;
    }
    filtered
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::vpn::netstack::UserspaceNetStack;
    use std::net::IpAddr;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn profiles_for_region_has_no_fallback_and_none_selects_all() {
        let profiles = vec![PathBuf::from("AE-Dubai.ovpn"), PathBuf::from("SG-Singapore.ovpn")];
        assert_eq!(
            profiles_for_region(&profiles, Some("SG")).unwrap(),
            vec![PathBuf::from("SG-Singapore.ovpn")]
        );
        assert!(profiles_for_region(&profiles, Some("ZZ")).is_err());
        assert_eq!(profiles_for_region(&profiles, None).unwrap(), profiles);
        assert_eq!(normalize_region(Some("  ")), None);
    }

    #[test]
    fn parses_profile_region_codes() {
        assert_eq!(
            profile_region(Path::new("/etc/fastvpnrelay/profiles/NCVPN-AE-Dubai-TCP.ovpn")).as_deref(),
            Some("AE")
        );
        assert_eq!(
            profile_region(Path::new("NCVPN-BA-Sarajevo - Virtual-TCP.ovpn")).as_deref(),
            Some("BA")
        );
        assert_eq!(profile_region(Path::new("sg-singapore.conf")).as_deref(), Some("SG"));
        assert_eq!(profile_region(Path::new("custom.ovpn")), None);
    }

    #[test]
    fn filters_profiles_by_allowed_blocked_virtual_with_fallback() {
        let all = vec![
            PathBuf::from("NCVPN-AE-Dubai-TCP.ovpn"),
            PathBuf::from("NCVPN-AU-Sydney-TCP.ovpn"),
            PathBuf::from("NCVPN-AZ-Baku - Virtual-TCP.ovpn"),
            PathBuf::from("NCVPN-SG-Singapore-TCP.ovpn"),
        ];

        let allowed = filter_profiles(all.clone(), &["AE".into(), "SG".into()], &[], false);
        assert_eq!(
            allowed,
            vec![
                PathBuf::from("NCVPN-AE-Dubai-TCP.ovpn"),
                PathBuf::from("NCVPN-SG-Singapore-TCP.ovpn"),
            ]
        );

        let blocked_and_no_virtual = filter_profiles(all.clone(), &[], &["AU".into()], true);
        assert_eq!(
            blocked_and_no_virtual,
            vec![
                PathBuf::from("NCVPN-AE-Dubai-TCP.ovpn"),
                PathBuf::from("NCVPN-SG-Singapore-TCP.ovpn"),
            ]
        );

        // Empty match falls back to all profiles so VPN cannot strand itself.
        let fallback = filter_profiles(all.clone(), &["ZZ".into()], &[], false);
        assert_eq!(fallback, all);
    }

    fn unit_cfg(profiles_dir: PathBuf) -> Config {
        Config {
            public_listen: "0.0.0.0:0".parse().unwrap(),
            local_listen: "127.0.0.1:0".parse().unwrap(),
            admin_listen: "127.0.0.1:0".parse().unwrap(),
            vpn_protocol: VpnProtocol::WireGuard,
            vpn_profiles_dir: profiles_dir,
            vpn_profile: None,
            vpn_auth_file: None,
            vpn_credentials: None,
            vpn_mtu: None,
            vpn_connect_timeout_secs: 5,
            vpn_allowed_regions: Vec::new(),
            vpn_blocked_regions: Vec::new(),
            vpn_exclude_virtual: false,
            tls_cert: PathBuf::from("/nonexistent.crt"),
            tls_key: PathBuf::from("/nonexistent.key"),
            tokens_file: PathBuf::from("/nonexistent-tokens.json"),
            admin_token_file: PathBuf::from("/nonexistent-admin"),
            default_rpm: 60,
            default_max_concurrent: 16,
            max_header_bytes: 65_536,
            connect_timeout_secs: 10,
            tunnel_connect_timeout_secs: 1,
            idle_timeout_secs: 300,
            auto_rotate: false,
            rotate_cooldown_secs: 20,
            allowed_ports: None,
            blocked_ports: vec![],
            allow_private_targets: true,
            public_no_auth: false,
            public_bandwidth_bytes_per_sec: 1_048_576,
            max_concurrent_connections: 128,
        }
    }

    fn unit_region_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fvr-unit-{}-{}-{}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn dial_region_err(mgr: &VpnManager, region: &str, target: SocketAddr) -> anyhow::Error {
        match mgr.dial_region(region, target).await {
            Ok(_) => panic!("expected dial_region to succeed"),
            Err(err) => err,
        }
    }

    #[tokio::test]
    async fn dial_region_rejects_invalid_region_without_global_side_effects() {
        let mgr = VpnManager::new(Arc::new(unit_cfg(unit_region_dir("invalid"))));
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        for region in ["", "  ", "US1", "1A", "a", "us "] {
            let err = dial_region_err(&mgr, region, target).await;
            assert!(!err.to_string().is_empty(), "region {region:?} must produce an error");
        }
        assert!(
            mgr.active.read().await.is_none(),
            "global active tunnel must stay empty"
        );
        assert!(
            mgr.region_tunnels.read().await.is_empty(),
            "region pool must stay empty"
        );
    }

    #[tokio::test]
    async fn dial_region_rejects_not_allowed_region() {
        let dir = unit_region_dir("allowed");
        let mut cfg = unit_cfg(dir.clone());
        cfg.vpn_allowed_regions = vec!["SG".into()];
        std::fs::write(dir.join("NCVPN-SG-Singapore.conf"), "").unwrap();
        let mgr = VpnManager::new(Arc::new(cfg));
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let err = dial_region_err(&mgr, "AE", target).await;
        assert!(
            err.to_string().contains("no VPN profiles available for region AE"),
            "unexpected error: {err}"
        );
        assert!(mgr.active.read().await.is_none());
        assert!(mgr.region_tunnels.read().await.is_empty());
    }

    #[tokio::test]
    async fn dial_region_rejects_blocked_region() {
        let dir = unit_region_dir("blocked");
        let mut cfg = unit_cfg(dir.clone());
        cfg.vpn_blocked_regions = vec!["SG".into()];
        // Two profiles: with only SG present the region filter would fall back
        // to all profiles (so a VPN cannot strand itself), masking the block.
        std::fs::write(dir.join("NCVPN-SG-Singapore.conf"), "").unwrap();
        std::fs::write(dir.join("NCVPN-AE-Dubai.conf"), "").unwrap();
        let mgr = VpnManager::new(Arc::new(cfg));
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let err = dial_region_err(&mgr, "SG", target).await;
        assert!(
            err.to_string().contains("no VPN profiles available for region SG"),
            "unexpected error: {err}"
        );
        assert!(mgr.active.read().await.is_none());
        assert!(mgr.region_tunnels.read().await.is_empty());
    }

    #[tokio::test]
    async fn dial_region_enforces_allowed_list_without_filter_fallback() {
        // Only a disallowed region is on disk: `filter_profiles` would fall
        // back to all profiles, but `dial_region` must reject the request.
        let dir = unit_region_dir("allowed-fallback");
        let mut cfg = unit_cfg(dir.clone());
        cfg.vpn_allowed_regions = vec!["SG".into()];
        std::fs::write(dir.join("NCVPN-AE-Dubai.conf"), "").unwrap();
        let mgr = VpnManager::new(Arc::new(cfg));
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let err = dial_region_err(&mgr, "AE", target).await;
        assert!(
            err.to_string().contains("no VPN profiles available for region AE"),
            "unexpected error: {err}"
        );
        assert!(mgr.active.read().await.is_none());
        assert!(mgr.region_tunnels.read().await.is_empty());
    }

    #[tokio::test]
    async fn dial_region_unknown_region_has_no_profiles() {
        let mgr = VpnManager::new(Arc::new(unit_cfg(unit_region_dir("unknown"))));
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let err = dial_region_err(&mgr, "XX", target).await;
        assert!(
            err.to_string().contains("no VPN profiles available for region XX"),
            "unexpected error: {err}"
        );
        assert!(mgr.active.read().await.is_none());
        assert!(mgr.region_tunnels.read().await.is_empty());
    }

    #[tokio::test]
    async fn dial_region_attempts_connect_for_known_region_without_global_side_effects() {
        let dir = unit_region_dir("connect");
        // Malformed profile: discovery succeeds, tunnel handshake fails fast at
        // profile parse time — no real WireGuard setup is involved.
        std::fs::write(dir.join("NCVPN-SG-Singapore.conf"), "not a wireguard config\n").unwrap();
        let mgr = VpnManager::new(Arc::new(unit_cfg(dir)));
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let err = dial_region_err(&mgr, "SG", target).await;
        assert!(
            err.to_string().contains("WireGuard profile missing")
                || err.to_string().contains("missing [Interface] PrivateKey"),
            "expected profile-parse error, got {err}"
        );
        assert!(mgr.active.read().await.is_none());
        assert!(
            mgr.region_tunnels.read().await.is_empty(),
            "failed connect must not cache a tunnel"
        );
    }

    #[tokio::test]
    async fn dial_region_reuses_seeded_region_tunnel() {
        let dir = unit_region_dir("cached");
        std::fs::write(dir.join("NCVPN-SG-Singapore.conf"), "not a wireguard config\n").unwrap();
        let mgr = VpnManager::new(Arc::new(unit_cfg(dir.clone())));
        // Seed the region pool with a tunnel whose netstack can never complete
        // a connect (no peer on the channel device).
        let (tun_tx, _tx2) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let (_rx2, tun_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let handle = UserspaceNetStack::spawn(IpAddr::V4("10.0.0.1".parse().unwrap()), 24, 1420, tun_rx, tun_tx);
        let tunnel = ActiveTunnel {
            protocol: "wireguard",
            profile: "NCVPN-SG-Singapore.conf".into(),
            local_ip: IpAddr::V4("10.0.0.1".parse().unwrap()),
            netstack: handle,
            alive: Arc::new(AtomicBool::new(true)),
            shutdown_tx: watch::channel(true).0,
        };
        mgr.region_tunnels.write().await.insert("SG".into(), tunnel);

        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let err = dial_region_err(&mgr, "SG", target).await;
        assert!(
            err.to_string().contains("timeout"),
            "expected netstack connect timeout for seeded tunnel, got {err}"
        );
        assert!(mgr.active.read().await.is_none(), "global active untouched");
        let pool = mgr.region_tunnels.read().await;
        assert_eq!(pool.len(), 1, "region pool unchanged (no duplicate tunnel)");
        assert!(pool.contains_key("SG"));
    }
}
