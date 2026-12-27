//! Native Rust VPN lifecycle manager: profile discovery, round-robin rotation,
//! cooldown gating, in-flight deduplication, and health/exit-IP tracking.

use std::collections::VecDeque;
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

/// Extract a 2-letter uppercase country/region code from a VPN profile filename
/// (e.g. `NCVPN-AE-Dubai-TCP.ovpn` -> `Some("AE")`, `SG-Singapore.conf` -> `Some("SG")`).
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
}
