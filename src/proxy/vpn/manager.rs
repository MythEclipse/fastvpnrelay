//! Native Rust VPN lifecycle manager: profile discovery, round-robin rotation,
//! cooldown gating, in-flight deduplication, and health/exit-IP tracking.

use std::collections::{HashMap, HashSet, VecDeque};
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
use tokio::sync::{Mutex, Notify, RwLock, Semaphore, watch};
use tokio::task::JoinSet;

use crate::proxy::config::{Config, VpnProtocol};
use crate::proxy::vpn::openvpn::OpenVpnTunnel;
use crate::proxy::vpn::openvpn::config::OvpnProfile;
use crate::proxy::vpn::wireguard::{WireGuardProfile, WireGuardTunnel};
use crate::proxy::vpn::{ActiveTunnel, EgressDialer, VpnStream};

const MAX_ROTATION_HISTORY: usize = 50;
const MAX_PROBE_CONCURRENCY: usize = 64;
const MAX_CONNECT_ATTEMPTS: usize = 5;
const MIN_SWITCH_IMPROVEMENT_MS: u64 = 25;
const MIN_SWITCH_IMPROVEMENT_RATIO: f64 = 0.75;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RegionLatency {
    pub region: String,
    pub profile: String,
    pub latency_ms: Option<u64>,
    pub reachable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileMeta {
    pub region: Option<String>,
    pub location: String,
    pub transport: Option<&'static str>,
    pub is_virtual: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RegionSubLocation {
    pub location: String,
    pub is_virtual: bool,
    pub best_profile: String,
    pub best_transport: Option<&'static str>,
    pub latency_ms: Option<u64>,
    pub reachable: bool,
    pub tcp_profile: Option<String>,
    pub tcp_latency_ms: Option<u64>,
    pub udp_profile: Option<String>,
    pub udp_latency_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RegionGroup {
    pub region: String,
    pub best_profile: String,
    pub best_location: String,
    pub best_transport: Option<&'static str>,
    pub latency_ms: Option<u64>,
    pub reachable: bool,
    pub sub_count: usize,
    pub profile_count: usize,
    pub has_tcp: bool,
    pub has_udp: bool,
    pub all_virtual: bool,
    pub locations: Vec<RegionSubLocation>,
}

struct LatencySnapshot {
    checked_at: Instant,
    checked_at_unix: u64,
    profile_latencies: HashMap<String, u64>,
    region_latencies: Vec<RegionLatency>,
}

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

type RegionInflightMap = HashMap<String, (watch::Sender<bool>, watch::Receiver<bool>)>;

struct RegionInflightGuard {
    state: Arc<Mutex<RegionInflightMap>>,
    region: String,
    tx: Option<watch::Sender<bool>>,
    active: bool,
}

impl RegionInflightGuard {
    async fn finish(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut state = self.state.lock().await;
        state.remove(&self.region);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for RegionInflightGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let tx = self.tx.take();
        let region = std::mem::take(&mut self.region);
        if let Ok(mut state) = self.state.try_lock() {
            state.remove(&region);
            if let Some(tx) = tx {
                let _ = tx.send(true);
            }
        } else {
            let state_arc = Arc::clone(&self.state);
            tokio::spawn(async move {
                let mut state = state_arc.lock().await;
                state.remove(&region);
                if let Some(tx) = tx {
                    let _ = tx.send(true);
                }
            });
        }
    }
}

struct WarmTunnel {
    profile_index: usize,
    region: Option<String>,
    tunnel: ActiveTunnel,
    exit_ip: Option<String>,
}

pub struct VpnManager {
    cfg: Arc<Config>,
    profiles: RwLock<Vec<PathBuf>>,
    active: Arc<RwLock<Option<ActiveTunnel>>>,
    standby_tunnels: Arc<Mutex<VecDeque<WarmTunnel>>>,
    warm_refill_notify: Arc<Notify>,
    warm_refill_lock: Arc<Mutex<()>>,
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
    region_inflight: Arc<Mutex<RegionInflightMap>>,
    latency: RwLock<Option<LatencySnapshot>>,
}

impl VpnManager {
    pub fn new(cfg: Arc<Config>) -> Arc<Self> {
        let profiles = discover_profiles(&cfg.vpn_profiles_dir, cfg.vpn_protocol);
        let cooldown = Duration::from_secs(cfg.rotate_cooldown_secs.max(1));
        Arc::new(Self {
            cfg,
            profiles: RwLock::new(profiles),
            active: Arc::new(RwLock::new(None)),
            standby_tunnels: Arc::new(Mutex::new(VecDeque::new())),
            warm_refill_notify: Arc::new(Notify::new()),
            warm_refill_lock: Arc::new(Mutex::new(())),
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
            region_inflight: Arc::new(Mutex::new(HashMap::new())),
            latency: RwLock::new(None),
        })
    }

    fn standby_target(&self) -> usize {
        self.cfg.vpn_warm_pool_size.saturating_sub(1)
    }

    async fn prune_dead_standbys(&self) -> usize {
        let mut pool = self.standby_tunnels.lock().await;
        let mut i = 0;
        while i < pool.len() {
            if pool[i].tunnel.is_alive() {
                i += 1;
            } else if let Some(dead) = pool.remove(i) {
                dead.tunnel.shutdown();
            }
        }
        pool.len()
    }

    async fn take_live_standby(&self, exclude_profile: Option<&str>) -> Option<WarmTunnel> {
        let mut pool = self.standby_tunnels.lock().await;
        let mut skipped = VecDeque::new();
        let mut chosen = None;
        while let Some(item) = pool.pop_front() {
            if !item.tunnel.is_alive() {
                item.tunnel.shutdown();
                continue;
            }
            if chosen.is_none() && exclude_profile != Some(item.tunnel.profile.as_str()) {
                chosen = Some(item);
            } else {
                skipped.push_back(item);
            }
        }
        *pool = skipped;
        chosen
    }

    async fn take_standby_by_profile(&self, profile_name: &str) -> Option<WarmTunnel> {
        let mut pool = self.standby_tunnels.lock().await;
        let mut i = 0;
        while i < pool.len() {
            if !pool[i].tunnel.is_alive() {
                if let Some(dead) = pool.remove(i) {
                    dead.tunnel.shutdown();
                }
                continue;
            }
            if pool[i].tunnel.profile == profile_name {
                return pool.remove(i);
            }
            i += 1;
        }
        None
    }

    async fn connect_verified_candidate(&self, idx: usize, path: &Path, host_ip: Option<&str>) -> Result<WarmTunnel> {
        let tunnel = self.connect_profile(path).await?;
        let exit_ip = tunnel.netstack.probe_exit_ip().await.ok();
        if is_egress_leaked(exit_ip.as_deref(), host_ip) {
            tracing::error!(
                profile = %tunnel.profile,
                exit_ip = ?exit_ip,
                host_ip = ?host_ip,
                "warm standby VPN tunnel egress IP matches host IP; rejecting leaked tunnel"
            );
            tunnel.shutdown();
            bail!("VPN tunnel {} leaked host IP", path.display());
        }
        Ok(WarmTunnel {
            profile_index: idx,
            region: profile_region(path),
            tunnel,
            exit_ip,
        })
    }

    async fn refill_warm_pool(&self) {
        let target = self.standby_target();
        if target == 0 {
            return;
        }
        let _refill_guard = self.warm_refill_lock.lock().await;
        let mut live_count = self.prune_dead_standbys().await;
        if live_count >= target {
            return;
        }

        let active_profile = {
            let guard = self.active.read().await;
            let Some(active) = guard.as_ref().filter(|t| t.is_alive()) else {
                return;
            };
            active.profile.clone()
        };

        let mut profiles = self.profiles.read().await.clone();
        if profiles.is_empty() {
            profiles = self.refresh_profiles().await;
        }
        if profiles.is_empty() {
            return;
        }

        let mut used_profiles = HashSet::new();
        let mut used_regions = HashSet::new();
        if let Some(region) = profile_region(Path::new(&active_profile)) {
            used_regions.insert(region);
        }
        used_profiles.insert(active_profile);

        {
            let pool = self.standby_tunnels.lock().await;
            for item in pool.iter() {
                used_profiles.insert(item.tunnel.profile.clone());
                if let Some(ref r) = item.region {
                    used_regions.insert(r.clone());
                }
            }
        }

        let missing = target.saturating_sub(live_count);
        let start_idx = (self.rotation_state.lock().await.current_index + 1) % profiles.len();
        let candidates = select_warm_candidates(&profiles, &used_profiles, &used_regions, start_idx, missing);
        if candidates.is_empty() {
            return;
        }

        let host_ip = self.ensure_host_ip().await;
        let max_attempts = MAX_CONNECT_ATTEMPTS.max(missing * 2);
        for (idx, path) in candidates.into_iter().take(max_attempts) {
            if live_count >= target {
                break;
            }
            match self.connect_verified_candidate(idx, &path, host_ip.as_deref()).await {
                Ok(warm) => {
                    let cur_active = self.active.read().await.as_ref().map(|t| t.profile.clone());
                    let mut pool = self.standby_tunnels.lock().await;
                    let duplicate = cur_active.as_deref() == Some(warm.tunnel.profile.as_str())
                        || pool.iter().any(|s| s.tunnel.profile == warm.tunnel.profile);
                    if duplicate || pool.len() >= target {
                        drop(pool);
                        warm.tunnel.shutdown();
                        continue;
                    }
                    let profile = warm.tunnel.profile.clone();
                    let region = warm.region.clone();
                    let exit_ip = warm.exit_ip.clone();
                    pool.push_back(warm);
                    live_count = pool.len();
                    tracing::info!(
                        protocol = self.protocol(),
                        profile = %profile,
                        region = ?region,
                        exit_ip = ?exit_ip,
                        warm_standbys = live_count,
                        target = target,
                        "warmed standby VPN tunnel"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        profile = %path.display(),
                        error = %err,
                        "warm standby VPN connection failed; trying next candidate"
                    );
                }
            }
        }
    }

    fn rotation_wait_timeout(&self) -> Duration {
        Duration::from_secs(
            self.cfg
                .vpn_connect_timeout_secs
                .saturating_add(self.cfg.vpn_probe_timeout_secs)
                .saturating_add(5)
                .max(1),
        )
    }

    async fn is_rotating(&self) -> bool {
        self.rotation_state.lock().await.inflight.is_some()
    }

    /// Connect the initial VPN profile in the background so the HTTP/admin panel
    /// boots immediately without blocking on a slow remote handshake.
    pub fn start_background(self: &Arc<Self>) {
        let mgr = Arc::clone(self);
        if mgr.standby_target() > 0 {
            let refill_mgr = Arc::clone(&mgr);
            tokio::spawn(async move {
                loop {
                    refill_mgr.warm_refill_notify.notified().await;
                    refill_mgr.refill_warm_pool().await;
                }
            });
        }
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
            let mut last_optimize = Instant::now();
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
                    last_optimize = Instant::now();
                } else {
                    if mgr.standby_target() > 0 && mgr.prune_dead_standbys().await < mgr.standby_target() {
                        mgr.warm_refill_notify.notify_one();
                    }
                    if mgr.cfg.vpn_prefer_fastest
                        && mgr.cfg.vpn_latency_refresh_secs > 0
                        && mgr.cfg.vpn_profile.is_none()
                        && last_optimize.elapsed() >= Duration::from_secs(mgr.cfg.vpn_latency_refresh_secs)
                    {
                        last_optimize = Instant::now();
                        match mgr.optimize_fastest_inner("latency_optimize", true, false).await {
                            Ok(true) => {
                                tracing::info!(
                                    protocol = mgr.protocol(),
                                    "switched global VPN tunnel to a faster region"
                                );
                            }
                            Ok(false) => {}
                            Err(err) => {
                                tracing::warn!(error = %err, "periodic latency optimization failed");
                            }
                        }
                    }
                }
            }
        });
    }

    async fn connect_initial(&self, preferred: Option<&str>) -> Result<()> {
        let (waiter, tx) = {
            let mut state = self.rotation_state.lock().await;
            if let Some((_, rx)) = &state.inflight {
                (Some(rx.clone()), None)
            } else {
                let (tx, rx) = watch::channel(false);
                state.inflight = Some((tx.clone(), rx));
                (None, Some(tx))
            }
        };
        if let Some(mut rx) = waiter {
            let _ = tokio::time::timeout(self.rotation_wait_timeout(), async {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
            return Ok(());
        }
        let Some(tx) = tx else {
            return Ok(());
        };
        let mut guard = InflightGuard {
            state: Arc::clone(&self.rotation_state),
            tx: Some(tx),
            active: true,
        };
        let result = self.connect_initial_inner(preferred).await;
        // Wake waiters without triggering rotation cooldown on initial boot.
        guard.finish(false).await;
        if result.is_ok() && self.standby_target() > 0 {
            self.warm_refill_notify.notify_one();
        }
        result
    }

    async fn connect_initial_inner(&self, preferred: Option<&str>) -> Result<()> {
        if let Some(name) = preferred {
            let profiles = self.refresh_profiles().await;
            if let Some(idx) = profiles
                .iter()
                .position(|p| p.file_name().and_then(|n| n.to_str()) == Some(name))
            {
                let path = profiles[idx].clone();
                match self.connect_profile(&path).await {
                    Ok(tunnel) => {
                        let probed_ip = tunnel.netstack.probe_exit_ip().await.ok();
                        {
                            let mut state = self.rotation_state.lock().await;
                            state.current_index = idx;
                        }
                        *self.exit_ip.write().await = probed_ip;
                        *self.active.write().await = Some(tunnel);
                        return Ok(());
                    }
                    Err(err) => {
                        tracing::warn!(
                            profile = name,
                            error = %err,
                            "preferred VPN profile failed; selecting fastest reachable region"
                        );
                    }
                }
            }
        }

        let profiles = self.probe_and_rank_profiles().await;
        if profiles.is_empty() {
            bail!(
                "no {} profiles found in {}",
                profile_extension(self.cfg.vpn_protocol),
                self.cfg.vpn_profiles_dir.display()
            );
        }
        let order = candidate_order(&profiles, None, true);
        let (idx, tunnel, probed_ip) = self.connect_first_available(&profiles, &order).await?;
        let active_name = tunnel.profile.clone();
        let active_region = profile_region(&profiles[idx]);
        let latency_ms = self
            .latency
            .read()
            .await
            .as_ref()
            .and_then(|s| s.profile_latencies.get(&active_name).copied());
        {
            let mut state = self.rotation_state.lock().await;
            state.current_index = idx;
        }
        *self.exit_ip.write().await = probed_ip;
        *self.active.write().await = Some(tunnel);
        tracing::info!(
            protocol = self.protocol(),
            profile = %active_name,
            region = ?active_region,
            latency_ms = ?latency_ms,
            "connected initial global VPN tunnel"
        );
        Ok(())
    }

    async fn probe_profile_rtt(protocol: VpnProtocol, path: PathBuf, timeout: Duration) -> Option<Duration> {
        match protocol {
            VpnProtocol::OpenVpn => {
                let path_for_parse = path.clone();
                let profile = tokio::task::spawn_blocking(move || OvpnProfile::from_file(&path_for_parse))
                    .await
                    .ok()?
                    .ok()?;
                OpenVpnTunnel::probe_rtt(&profile, timeout).await.ok()
            }
            VpnProtocol::WireGuard => {
                let path_for_parse = path.clone();
                let profile = tokio::task::spawn_blocking(move || WireGuardProfile::from_file(&path_for_parse))
                    .await
                    .ok()?
                    .ok()?;
                WireGuardTunnel::probe_rtt(&profile, timeout).await.ok()
            }
        }
    }

    async fn probe_and_rank_profiles(&self) -> Vec<PathBuf> {
        let candidates = self.refresh_profiles().await;
        if !self.cfg.vpn_prefer_fastest || candidates.is_empty() {
            return candidates;
        }
        let timeout = Duration::from_secs(self.cfg.vpn_probe_timeout_secs.max(1));
        let protocol = self.cfg.vpn_protocol;
        let semaphore = Arc::new(Semaphore::new(MAX_PROBE_CONCURRENCY));
        let mut join_set = JoinSet::new();

        for path in candidates {
            let sem = Arc::clone(&semaphore);
            join_set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                let rtt = Self::probe_profile_rtt(protocol, path.clone(), timeout).await;
                (path, rtt)
            });
        }

        let mut results = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(item) = res {
                results.push(item);
            }
        }

        let probed_count = results.len();
        let (ranked, profile_latencies, region_latencies) = rank_profiles(results);
        let reachable_count = profile_latencies.len();
        let fastest = region_latencies.iter().find(|r| r.reachable).cloned();

        let checked_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        *self.profiles.write().await = ranked.clone();
        *self.latency.write().await = Some(LatencySnapshot {
            checked_at: Instant::now(),
            checked_at_unix,
            profile_latencies,
            region_latencies,
        });

        tracing::info!(
            protocol = self.protocol(),
            probed = probed_count,
            reachable = reachable_count,
            fastest_region = ?fastest.as_ref().map(|r| r.region.as_str()),
            fastest_profile = ?fastest.as_ref().map(|r| r.profile.as_str()),
            fastest_latency_ms = ?fastest.as_ref().and_then(|r| r.latency_ms),
            "completed multi-region VPN latency probe"
        );
        ranked
    }

    async fn ensure_host_ip(&self) -> Option<String> {
        if let Some(cached) = self.host_ip.read().await.clone() {
            return Some(cached);
        }
        if self.cfg.allow_private_targets {
            return None;
        }
        let detected = probe_host_ip_direct().await;
        if let Some(ref ip) = detected {
            *self.host_ip.write().await = Some(ip.clone());
        }
        detected
    }

    async fn connect_first_available(
        &self,
        profiles: &[PathBuf],
        order: &[usize],
    ) -> Result<(usize, ActiveTunnel, Option<String>)> {
        let host_ip = self.ensure_host_ip().await;
        let mut last_err = None;
        for &idx in order.iter().take(MAX_CONNECT_ATTEMPTS) {
            let path = &profiles[idx];
            match self.connect_profile(path).await {
                Ok(tunnel) => {
                    let exit_ip = tunnel.netstack.probe_exit_ip().await.ok();
                    if is_egress_leaked(exit_ip.as_deref(), host_ip.as_deref()) {
                        tracing::error!(
                            profile = %tunnel.profile,
                            exit_ip = ?exit_ip,
                            host_ip = ?host_ip,
                            "VPN tunnel egress IP matches host IP; rejecting leaked tunnel"
                        );
                        tunnel.shutdown();
                        last_err = Some(anyhow::anyhow!("VPN tunnel {} leaked host IP", path.display()));
                        continue;
                    }
                    return Ok((idx, tunnel, exit_ip));
                }
                Err(err) => {
                    tracing::warn!(
                        profile = %path.display(),
                        error = %err,
                        "VPN candidate connection failed; trying next candidate"
                    );
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no reachable VPN profiles available")))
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
        let current_name = {
            let active = self.active.read().await;
            active.as_ref().map(|t| t.profile.clone())
        };
        if let Some(warm) = self.take_live_standby(current_name.as_deref()).await {
            tracing::info!(
                protocol = self.protocol(),
                profile = %warm.tunnel.profile,
                region = ?warm.region,
                exit_ip = ?warm.exit_ip,
                reason = reason,
                "promoted warm standby VPN tunnel instantly"
            );
            self.swap_active_tunnel(reason, warm.profile_index, warm.tunnel, warm.exit_ip)
                .await;
            if self.standby_target() > 0 {
                self.warm_refill_notify.notify_one();
            }
            return Ok(());
        }

        let needs_refresh = if self.cfg.vpn_prefer_fastest {
            if reason == "auto_reconnect" {
                true
            } else {
                let guard = self.latency.read().await;
                match guard.as_ref() {
                    None => true,
                    Some(snapshot) => {
                        self.cfg.vpn_latency_refresh_secs > 0
                            && snapshot.checked_at.elapsed() >= Duration::from_secs(self.cfg.vpn_latency_refresh_secs)
                    }
                }
            }
        } else {
            false
        };

        let profiles = if needs_refresh {
            self.probe_and_rank_profiles().await
        } else {
            let mut list = self.refresh_profiles().await;
            if self.cfg.vpn_prefer_fastest
                && let Some(snapshot) = self.latency.read().await.as_ref()
            {
                let latencies = &snapshot.profile_latencies;
                list.sort_by(|a, b| {
                    let la = latencies.get(profile_filename(a).as_str()).copied();
                    let lb = latencies.get(profile_filename(b).as_str()).copied();
                    match (la, lb) {
                        (Some(da), Some(db)) => da.cmp(&db).then_with(|| a.cmp(b)),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => a.cmp(b),
                    }
                });
                *self.profiles.write().await = list.clone();
            }
            list
        };
        if profiles.is_empty() {
            bail!(
                "no {} profiles found in {}",
                profile_extension(self.cfg.vpn_protocol),
                self.cfg.vpn_profiles_dir.display()
            );
        }

        let current_name = {
            let active = self.active.read().await;
            active.as_ref().map(|t| t.profile.clone())
        };
        let order = candidate_order(&profiles, current_name.as_deref(), reason == "auto_reconnect");
        let (next_idx, new_tunnel, new_ip) = self.connect_first_available(&profiles, &order).await?;
        self.swap_active_tunnel(reason, next_idx, new_tunnel, new_ip).await;
        if self.standby_target() > 0 {
            self.warm_refill_notify.notify_one();
        }
        Ok(())
    }

    async fn swap_active_tunnel(&self, reason: &str, new_idx: usize, new_tunnel: ActiveTunnel, new_ip: Option<String>) {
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
            state.current_index = new_idx;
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
    }

    async fn optimize_fastest_inner(
        &self,
        reason: &str,
        require_hysteresis: bool,
        bypass_cooldown: bool,
    ) -> Result<bool> {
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

        let result: Result<bool> = async {
            let profiles = self.probe_and_rank_profiles().await;
            if profiles.is_empty() {
                bail!(
                    "no {} profiles found in {}",
                    profile_extension(self.cfg.vpn_protocol),
                    self.cfg.vpn_profiles_dir.display()
                );
            }

            let (is_alive, active_profile) = {
                let active = self.active.read().await;
                match active.as_ref() {
                    Some(t) => (t.is_alive(), Some(t.profile.clone())),
                    None => (false, None),
                }
            };
            let fastest_name = profile_filename(&profiles[0]);
            let (fastest_ms, current_ms) = {
                let snap = self.latency.read().await;
                match snap.as_ref() {
                    Some(s) => (
                        s.profile_latencies.get(&fastest_name).copied(),
                        active_profile
                            .as_deref()
                            .and_then(|name| s.profile_latencies.get(name).copied()),
                    ),
                    None => (None, None),
                }
            };

            let Some(best_ms) = fastest_ms else {
                if is_alive {
                    return Ok(false);
                }
                let order = candidate_order(&profiles, None, true);
                let (idx, tunnel, new_ip) = self.connect_first_available(&profiles, &order).await?;
                self.swap_active_tunnel(reason, idx, tunnel, new_ip).await;
                return Ok(true);
            };

            if is_alive && let Some(ref current_name) = active_profile {
                if current_name == &fastest_name {
                    return Ok(false);
                }
                if require_hysteresis && !should_switch_to_faster(current_ms, best_ms) {
                    return Ok(false);
                }
            }

            if let Some(warm) = self.take_standby_by_profile(&fastest_name).await {
                tracing::info!(
                    protocol = self.protocol(),
                    profile = %warm.tunnel.profile,
                    region = ?warm.region,
                    exit_ip = ?warm.exit_ip,
                    reason = reason,
                    "promoted warm standby VPN tunnel for latency optimization"
                );
                self.swap_active_tunnel(reason, warm.profile_index, warm.tunnel, warm.exit_ip)
                    .await;
                if self.standby_target() > 0 {
                    self.warm_refill_notify.notify_one();
                }
                return Ok(true);
            }

            let order = candidate_order(&profiles, None, true);
            let (idx, tunnel, new_ip) = self.connect_first_available(&profiles, &order).await?;
            self.swap_active_tunnel(reason, idx, tunnel, new_ip).await;
            if self.standby_target() > 0 {
                self.warm_refill_notify.notify_one();
            }
            Ok(true)
        }
        .await;

        guard.finish(matches!(result, Ok(true))).await;
        result
    }
}

impl EgressDialer for VpnManager {
    fn dial(&self, target: SocketAddr) -> Pin<Box<dyn Future<Output = Result<VpnStream>> + Send + '_>> {
        let timeout = Duration::from_secs(self.cfg.tunnel_connect_timeout_secs.max(1));
        Box::pin(async move {
            let mut last_err = None;
            for attempt in 0..2 {
                self.wait_if_rotating().await;
                let (netstack, tunnel_profile) = {
                    let guard = self.active.read().await;
                    guard
                        .as_ref()
                        .filter(|t| t.is_alive())
                        .map(|t| (t.netstack.clone(), t.profile.clone()))
                        .context("native VPN tunnel is not connected")?
                };
                match netstack.connect(target, timeout).await {
                    Ok(stream) => return Ok(Box::new(stream) as VpnStream),
                    Err(err) => {
                        let rotating_or_swapped = self.is_rotating().await
                            || self
                                .active
                                .read()
                                .await
                                .as_ref()
                                .is_none_or(|t| !t.is_alive() || t.profile != tunnel_profile);
                        if attempt == 0 && rotating_or_swapped {
                            tracing::debug!(
                                profile = %tunnel_profile,
                                error = %err,
                                "dial failed during rotation/swap; waiting and retrying on new tunnel"
                            );
                            last_err = Some(err);
                            continue;
                        }
                        self.proxy_failures.fetch_add(1, Ordering::Relaxed);
                        return Err(err);
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("native VPN tunnel is not connected")))
        })
    }

    fn wait_if_rotating(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let rx = {
                let state = self.rotation_state.lock().await;
                state.inflight.as_ref().map(|(_, rx)| rx.clone())
            };
            if let Some(mut rx) = rx {
                let _ = tokio::time::timeout(self.rotation_wait_timeout(), async {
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

    fn wait_if_region_rotating(&self, region: &str) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let region = normalize_region(Some(region));
        Box::pin(async move {
            let Some(region) = region else {
                return;
            };
            let rx = {
                let state = self.region_inflight.lock().await;
                state.get(&region).map(|(_, rx)| rx.clone())
            };
            if let Some(mut rx) = rx {
                let _ = tokio::time::timeout(self.rotation_wait_timeout(), async {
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

    fn optimize_fastest(&self, reason: &str) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let reason = reason.to_owned();
        Box::pin(async move { self.optimize_fastest_inner(&reason, false, true).await })
    }

    fn switch_profile(&self, target: &str, reason: &str) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let target = target.trim().to_owned();
        let reason = reason.to_owned();
        Box::pin(async move {
            if target.is_empty() {
                bail!("target profile or region is required");
            }
            let (waiter, tx) = {
                let mut state = self.rotation_state.lock().await;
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

            let result: Result<bool> = async {
                let mut profiles = self.profiles.read().await.clone();
                if profiles.is_empty() {
                    profiles = self.refresh_profiles().await;
                }
                if profiles.is_empty() {
                    bail!(
                        "no {} profiles found in {}",
                        profile_extension(self.cfg.vpn_protocol),
                        self.cfg.vpn_profiles_dir.display()
                    );
                }

                let is_region_code = target.len() == 2 && target.bytes().all(|b| b.is_ascii_alphabetic());
                let (selected_indices, exact_profile): (Vec<usize>, Option<String>) = if is_region_code {
                    let code = target.to_ascii_uppercase();
                    if !self.cfg.vpn_allowed_regions.is_empty()
                        && !self
                            .cfg
                            .vpn_allowed_regions
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case(&code))
                    {
                        bail!("no VPN profiles available for region {code}");
                    }
                    if self
                        .cfg
                        .vpn_blocked_regions
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(&code))
                    {
                        bail!("no VPN profiles available for region {code}");
                    }
                    let mut matches: Vec<usize> = profiles
                        .iter()
                        .enumerate()
                        .filter(|(_, p)| profile_region(p).as_deref() == Some(code.as_str()))
                        .filter(|(_, p)| !self.cfg.vpn_exclude_virtual || !is_virtual_profile(p))
                        .map(|(i, _)| i)
                        .collect();
                    if matches.is_empty() {
                        bail!("no VPN profiles available for region {code}");
                    }
                    if let Some(snapshot) = self.latency.read().await.as_ref() {
                        let lat = &snapshot.profile_latencies;
                        matches.sort_by(|&a, &b| {
                            let la = lat.get(profile_filename(&profiles[a]).as_str()).copied();
                            let lb = lat.get(profile_filename(&profiles[b]).as_str()).copied();
                            match (la, lb) {
                                (Some(da), Some(db)) => da.cmp(&db).then_with(|| profiles[a].cmp(&profiles[b])),
                                (Some(_), None) => std::cmp::Ordering::Less,
                                (None, Some(_)) => std::cmp::Ordering::Greater,
                                (None, None) => profiles[a].cmp(&profiles[b]),
                            }
                        });
                    }
                    (matches, None)
                } else {
                    let Some(idx) = profiles.iter().position(|p| profile_filename(p) == target) else {
                        bail!("profile '{target}' not found in allowed profiles");
                    };
                    (vec![idx], Some(target.clone()))
                };

                if let Some(ref exact) = exact_profile {
                    let already_active = self
                        .active
                        .read()
                        .await
                        .as_ref()
                        .is_some_and(|t| t.is_alive() && t.profile == *exact);
                    if already_active {
                        return Ok(false);
                    }
                }

                for &idx in &selected_indices {
                    let name = profile_filename(&profiles[idx]);
                    if let Some(warm) = self.take_standby_by_profile(&name).await {
                        tracing::info!(
                            protocol = self.protocol(),
                            profile = %warm.tunnel.profile,
                            region = ?warm.region,
                            exit_ip = ?warm.exit_ip,
                            reason = reason,
                            "promoted warm standby VPN tunnel for targeted switch"
                        );
                        self.swap_active_tunnel(&reason, warm.profile_index, warm.tunnel, warm.exit_ip)
                            .await;
                        if self.standby_target() > 0 {
                            self.warm_refill_notify.notify_one();
                        }
                        return Ok(true);
                    }
                }

                let (idx, tunnel, new_ip) = self.connect_first_available(&profiles, &selected_indices).await?;
                self.swap_active_tunnel(&reason, idx, tunnel, new_ip).await;
                if self.standby_target() > 0 {
                    self.warm_refill_notify.notify_one();
                }
                Ok(true)
            }
            .await;

            guard.finish(matches!(result, Ok(true))).await;
            result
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
            let mut profiles = match profiles_for_region(&all, Some(&region)) {
                Ok(p) => p,
                Err(err) => return Err(err),
            };
            if exclude_virtual {
                profiles.retain(|p| !is_virtual_profile(p));
            }
            if profiles.is_empty() {
                bail!("no VPN profiles available for region {region}");
            }
            if let Some(snapshot) = mgr.latency.read().await.as_ref() {
                let latencies = &snapshot.profile_latencies;
                profiles.sort_by(|a, b| {
                    let la = latencies.get(profile_filename(a).as_str()).copied();
                    let lb = latencies.get(profile_filename(b).as_str()).copied();
                    match (la, lb) {
                        (Some(da), Some(db)) => da.cmp(&db).then_with(|| a.cmp(b)),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => a.cmp(b),
                    }
                });
            }

            // Reuse an existing live tunnel for this region, connecting lazily
            // on first use. Never wait on or mutate the global active tunnel.
            mgr.wait_if_region_rotating(&region).await;
            let existing = {
                let guard = mgr.region_tunnels.read().await;
                guard
                    .get(&region)
                    .filter(|t| t.is_alive())
                    .map(|t| (t.netstack.clone(), t.profile.clone()))
            };
            if let Some((netstack, tunnel_profile)) = existing {
                match netstack.connect(target, timeout).await {
                    Ok(stream) => return Ok(Box::new(stream) as VpnStream),
                    Err(err) => {
                        let rotating_or_swapped = mgr.region_inflight.lock().await.contains_key(&region)
                            || mgr
                                .region_tunnels
                                .read()
                                .await
                                .get(&region)
                                .is_none_or(|t| !t.is_alive() || t.profile != tunnel_profile);
                        if rotating_or_swapped {
                            mgr.wait_if_region_rotating(&region).await;
                            let refreshed = {
                                let guard = mgr.region_tunnels.read().await;
                                guard.get(&region).filter(|t| t.is_alive()).map(|t| t.netstack.clone())
                            };
                            if let Some(ns) = refreshed {
                                return Ok(Box::new(ns.connect(target, timeout).await?) as VpnStream);
                            }
                        }
                        mgr.proxy_failures.fetch_add(1, Ordering::Relaxed);
                        return Err(err);
                    }
                }
            }

            let (waiter, tx) = {
                let mut inflight = mgr.region_inflight.lock().await;
                if let Some((_, rx)) = inflight.get(&region) {
                    (Some(rx.clone()), None)
                } else {
                    let (tx, rx) = watch::channel(false);
                    inflight.insert(region.clone(), (tx.clone(), rx));
                    (None, Some(tx))
                }
            };
            if let Some(mut rx) = waiter {
                let _ = tokio::time::timeout(mgr.rotation_wait_timeout(), async {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
                let netstack = {
                    let guard = mgr.region_tunnels.read().await;
                    guard.get(&region).filter(|t| t.is_alive()).map(|t| t.netstack.clone())
                };
                let Some(ns) = netstack else {
                    bail!("region {region} tunnel failed to connect");
                };
                return match ns.connect(target, timeout).await {
                    Ok(stream) => Ok(Box::new(stream) as VpnStream),
                    Err(err) => {
                        mgr.proxy_failures.fetch_add(1, Ordering::Relaxed);
                        Err(err)
                    }
                };
            }
            let Some(tx) = tx else {
                bail!("region {region} tunnel failed to connect");
            };
            let mut inflight_guard = RegionInflightGuard {
                state: Arc::clone(&mgr.region_inflight),
                region: region.clone(),
                tx: Some(tx),
                active: true,
            };

            let mut connected_tunnel = None;
            let mut last_err = None;
            for candidate in profiles.iter().take(MAX_CONNECT_ATTEMPTS) {
                match mgr.connect_profile(candidate).await {
                    Ok(t) => {
                        connected_tunnel = Some(t);
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(
                            region = %region,
                            profile = %candidate.display(),
                            error = %err,
                            "region VPN candidate failed; trying next candidate"
                        );
                        last_err = Some(err);
                    }
                }
            }
            let Some(tunnel) = connected_tunnel else {
                inflight_guard.finish().await;
                return Err(
                    last_err.unwrap_or_else(|| anyhow::anyhow!("no reachable VPN profiles for region {region}"))
                );
            };
            let netstack = {
                let mut guard = mgr.region_tunnels.write().await;
                match guard.entry(region.clone()) {
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        if entry.get().is_alive() {
                            let ns = entry.get().netstack.clone();
                            drop(guard);
                            tunnel.shutdown();
                            ns
                        } else {
                            let ns = tunnel.netstack.clone();
                            let prev = entry.insert(tunnel);
                            prev.shutdown();
                            ns
                        }
                    }
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let ns = tunnel.netstack.clone();
                        entry.insert(tunnel);
                        ns
                    }
                }
            };
            inflight_guard.finish().await;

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

            let active_meta = profile.as_deref().map(|name| parse_profile_meta(Path::new(name)));
            let profiles_list = self.profiles.read().await.clone();
            let (profiles_available, available_regions) = {
                let mut set = HashSet::new();
                for p in &profiles_list {
                    if let Some(code) = profile_region(p) {
                        set.insert(code);
                    }
                }
                let mut regions: Vec<String> = set.into_iter().collect();
                regions.sort();
                (profiles_list.len(), regions)
            };
            let exit_ip = self.exit_ip.read().await.clone();
            let host_ip = self.host_ip.read().await.clone();
            let (last_rotate_at, is_rotating) = {
                let state = self.rotation_state.lock().await;
                (state.last_rotated_unix, state.inflight.is_some())
            };
            let mut rotating_regions: Vec<String> = self.region_inflight.lock().await.keys().cloned().collect();
            rotating_regions.sort();
            let warm_standbys: Vec<Value> = {
                let pool = self.standby_tunnels.lock().await;
                pool.iter()
                    .filter(|s| s.tunnel.is_alive())
                    .map(|s| {
                        let meta = parse_profile_meta(Path::new(&s.tunnel.profile));
                        json!({
                            "profile": s.tunnel.profile,
                            "region": s.region,
                            "location": meta.location,
                            "transport": meta.transport,
                            "exit_ip": s.exit_ip,
                            "local_ip": s.tunnel.local_ip.to_string(),
                            "alive": true,
                        })
                    })
                    .collect()
            };
            let active_regions_count = usize::from(healthy) + warm_standbys.len();
            let rotations: Vec<RotationRecord> = self.rotations.lock().await.iter().cloned().collect();
            let (active_latency_ms, fastest_region, fastest_profile, latency_checked_at, region_latencies, regions) = {
                let snap = self.latency.read().await;
                match snap.as_ref() {
                    Some(s) => {
                        let active_ms = profile
                            .as_deref()
                            .and_then(|name| s.profile_latencies.get(name).copied());
                        let fastest = s.region_latencies.iter().find(|r| r.reachable);
                        let grouped = build_region_groups(&profiles_list, Some(&s.profile_latencies));
                        (
                            active_ms,
                            fastest.map(|r| r.region.clone()),
                            fastest.map(|r| r.profile.clone()),
                            Some(s.checked_at_unix),
                            s.region_latencies.clone(),
                            grouped,
                        )
                    }
                    None => (
                        None,
                        None,
                        None,
                        None,
                        Vec::new(),
                        build_region_groups(&profiles_list, None),
                    ),
                }
            };

            json!({
                "healthy": healthy,
                "protocol": self.protocol(),
                "profile": profile,
                "active_region": active_meta.as_ref().and_then(|m| m.region.clone()),
                "active_location": active_meta.as_ref().map(|m| m.location.clone()),
                "active_transport": active_meta.as_ref().and_then(|m| m.transport),
                "profiles_available": profiles_available,
                "regions_available": available_regions.len(),
                "available_regions": available_regions,
                "regions": regions,
                "allowed_regions": self.cfg.vpn_allowed_regions,
                "blocked_regions": self.cfg.vpn_blocked_regions,
                "exclude_virtual": self.cfg.vpn_exclude_virtual,
                "prefer_fastest": self.cfg.vpn_prefer_fastest,
                "latency_ms": active_latency_ms,
                "fastest_region": fastest_region,
                "fastest_profile": fastest_profile,
                "latency_checked_at": latency_checked_at,
                "region_latencies": region_latencies,
                "local_ip": local_ip,
                "exit_ip": exit_ip,
                "host_ip": host_ip,
                "egress_verified": match (&exit_ip, &host_ip) {
                    (Some(e), Some(h)) => Some(e != h),
                    _ => None,
                },
                "dns_over_tunnel": self.cfg.vpn_dns_over_tunnel,
                "proxy_failures": self.proxy_failures.load(Ordering::Relaxed),
                "rotating": is_rotating,
                "rotating_regions": rotating_regions,
                "warm_pool_target": self.cfg.vpn_warm_pool_size,
                "active_regions_count": active_regions_count,
                "warm_standbys": warm_standbys,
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

fn is_egress_leaked(exit_ip: Option<&str>, host_ip: Option<&str>) -> bool {
    match (exit_ip.map(str::trim), host_ip.map(str::trim)) {
        (Some(exit), Some(host)) if !exit.is_empty() && !host.is_empty() => exit == host,
        _ => false,
    }
}

async fn probe_host_ip_direct() -> Option<String> {
    let client = wreq::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;
    for url in ["https://api.ipify.org", "https://ipv4.icanhazip.com"] {
        if let Ok(resp) = client.get(url).send().await
            && resp.status().is_success()
            && let Ok(text) = resp.text().await
        {
            let trimmed = text.trim();
            if trimmed.parse::<std::net::IpAddr>().is_ok() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn profile_filename(path: &Path) -> String {
    path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned()
}

pub fn parse_profile_meta(path: &Path) -> ProfileMeta {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown");
    let region = profile_region(path);
    let trimmed = stem
        .strip_prefix("NCVPN-")
        .or_else(|| stem.strip_prefix("ncvpn-"))
        .unwrap_or(stem);

    let (without_transport, transport) = if let Some(rest) = trimmed.strip_suffix("-TCP") {
        (rest, Some("TCP"))
    } else if let Some(rest) = trimmed.strip_suffix("-UDP") {
        (rest, Some("UDP"))
    } else if let Some(rest) = trimmed.strip_suffix("-tcp") {
        (rest, Some("TCP"))
    } else if let Some(rest) = trimmed.strip_suffix("-udp") {
        (rest, Some("UDP"))
    } else {
        (trimmed, None)
    };

    let after_region = if region.is_some() {
        without_transport
            .split_once(['-', '_', ' '])
            .map(|(_, rest)| rest.trim())
            .unwrap_or(without_transport)
    } else {
        without_transport.trim()
    };

    let is_virtual = after_region.to_ascii_lowercase().contains("virtual");
    let cleaned = if let Some(base) = after_region.strip_suffix(" - Virtual") {
        base.trim()
    } else if let Some(base) = after_region.strip_suffix(" - virtual") {
        base.trim()
    } else {
        after_region.trim()
    };

    let location = if cleaned.is_empty() {
        if is_virtual { "Virtual" } else { stem }.to_owned()
    } else {
        cleaned.to_owned()
    };

    ProfileMeta {
        region,
        location,
        transport,
        is_virtual,
    }
}

fn build_region_groups(profiles: &[PathBuf], latencies: Option<&HashMap<String, u64>>) -> Vec<RegionGroup> {
    let mut by_region: HashMap<String, Vec<(String, ProfileMeta, Option<u64>)>> = HashMap::new();
    for path in profiles {
        let filename = profile_filename(path);
        let meta = parse_profile_meta(path);
        let region = meta.region.clone().unwrap_or_else(|| filename.clone());
        let ms = latencies.and_then(|m| m.get(&filename).copied());
        by_region.entry(region).or_default().push((filename, meta, ms));
    }

    let mut groups = Vec::with_capacity(by_region.len());
    for (region, entries) in by_region {
        let profile_count = entries.len();
        let has_tcp = entries.iter().any(|(_, m, _)| m.transport == Some("TCP"));
        let has_udp = entries.iter().any(|(_, m, _)| m.transport == Some("UDP"));
        let all_virtual = entries.iter().all(|(_, m, _)| m.is_virtual);

        let mut by_loc: HashMap<String, Vec<(String, ProfileMeta, Option<u64>)>> = HashMap::new();
        for item in entries {
            by_loc.entry(item.1.location.clone()).or_default().push(item);
        }

        let mut locations = Vec::with_capacity(by_loc.len());
        for (location, mut loc_entries) in by_loc {
            loc_entries.sort_by(|(na, _, la), (nb, _, lb)| match (la, lb) {
                (Some(da), Some(db)) => da.cmp(db).then_with(|| na.cmp(nb)),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => na.cmp(nb),
            });

            let is_virtual = loc_entries.iter().all(|(_, m, _)| m.is_virtual);
            let best = &loc_entries[0];
            let mut tcp_profile = None;
            let mut tcp_latency_ms = None;
            let mut udp_profile = None;
            let mut udp_latency_ms = None;
            for (name, meta, ms) in &loc_entries {
                match meta.transport {
                    Some("TCP") if tcp_profile.is_none() => {
                        tcp_profile = Some(name.clone());
                        tcp_latency_ms = *ms;
                    }
                    Some("UDP") if udp_profile.is_none() => {
                        udp_profile = Some(name.clone());
                        udp_latency_ms = *ms;
                    }
                    _ => {}
                }
            }

            locations.push(RegionSubLocation {
                location,
                is_virtual,
                best_profile: best.0.clone(),
                best_transport: best.1.transport,
                latency_ms: best.2,
                reachable: best.2.is_some(),
                tcp_profile,
                tcp_latency_ms,
                udp_profile,
                udp_latency_ms,
            });
        }

        locations.sort_by(|a, b| match (a.latency_ms, b.latency_ms) {
            (Some(da), Some(db)) => da.cmp(&db).then_with(|| a.location.cmp(&b.location)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.location.cmp(&b.location),
        });

        let best_loc = &locations[0];
        let sub_count = locations.len();
        groups.push(RegionGroup {
            region,
            best_profile: best_loc.best_profile.clone(),
            best_location: best_loc.location.clone(),
            best_transport: best_loc.best_transport,
            latency_ms: best_loc.latency_ms,
            reachable: best_loc.reachable,
            sub_count,
            profile_count,
            has_tcp,
            has_udp,
            all_virtual,
            locations,
        });
    }

    groups.sort_by(|a, b| match (a.latency_ms, b.latency_ms) {
        (Some(da), Some(db)) => da.cmp(&db).then_with(|| a.region.cmp(&b.region)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.region.cmp(&b.region),
    });

    groups
}

/// Sort probed profiles by lowest RTT first (unreachable last), return the
/// sorted list, per-profile latency map, and per-region best-latency summary.
fn rank_profiles(
    mut probes: Vec<(PathBuf, Option<Duration>)>,
) -> (Vec<PathBuf>, HashMap<String, u64>, Vec<RegionLatency>) {
    probes.sort_by(|(pa, ra), (pb, rb)| match (ra, rb) {
        (Some(da), Some(db)) => da.cmp(db).then_with(|| pa.cmp(pb)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => pa.cmp(pb),
    });

    let mut ranked = Vec::with_capacity(probes.len());
    let mut profile_latencies = HashMap::new();
    let mut region_latencies = Vec::new();
    let mut seen_regions = std::collections::HashSet::new();

    for (path, rtt) in probes {
        let filename = profile_filename(&path);
        let region = profile_region(&path).unwrap_or_else(|| filename.clone());
        let latency_ms = rtt.map(|d| d.as_millis() as u64);
        if let Some(ms) = latency_ms {
            profile_latencies.insert(filename.clone(), ms);
        }
        if seen_regions.insert(region.clone()) {
            region_latencies.push(RegionLatency {
                region,
                profile: filename,
                latency_ms,
                reachable: latency_ms.is_some(),
            });
        }
        ranked.push(path);
    }

    (ranked, profile_latencies, region_latencies)
}

/// Return true when switching from `current_ms` to `best_ms` clears the
/// hysteresis threshold (avoiding flapping on minor jitter).
fn should_switch_to_faster(current_ms: Option<u64>, best_ms: u64) -> bool {
    let Some(cur) = current_ms else {
        return true;
    };
    best_ms.saturating_add(MIN_SWITCH_IMPROVEMENT_MS) <= cur
        && (best_ms as f64) <= (cur as f64) * MIN_SWITCH_IMPROVEMENT_RATIO
}

/// Select up to `needed` standby candidates starting at `start_idx` (wrapping).
/// Pass 1 prefers distinct regions not in `used_regions`; pass 2 falls back to
/// distinct `(region, location)` sub-locations; pass 3 uses any remaining unused profile.
fn select_warm_candidates(
    profiles: &[PathBuf],
    used_profiles: &HashSet<String>,
    used_regions: &HashSet<String>,
    start_idx: usize,
    needed: usize,
) -> Vec<(usize, PathBuf)> {
    let len = profiles.len();
    if len == 0 || needed == 0 {
        return Vec::new();
    }
    let start = start_idx % len;
    let mut picked = Vec::with_capacity(needed);
    let mut picked_indices = HashSet::new();
    let mut picked_regions = used_regions.clone();
    let mut picked_locations: HashSet<(String, String)> = HashSet::new();

    for offset in 0..len {
        let idx = (start + offset) % len;
        let path = &profiles[idx];
        let name = profile_filename(path);
        if used_profiles.contains(&name) {
            continue;
        }
        let meta = parse_profile_meta(path);
        if let Some(region) = meta.region.clone()
            && picked_regions.insert(region.clone())
        {
            picked_locations.insert((region, meta.location));
            picked.push((idx, path.clone()));
            picked_indices.insert(idx);
        }
    }

    for offset in 0..len {
        if picked.len() >= needed {
            break;
        }
        let idx = (start + offset) % len;
        if picked_indices.contains(&idx) {
            continue;
        }
        let path = &profiles[idx];
        let name = profile_filename(path);
        if used_profiles.contains(&name) {
            continue;
        }
        let meta = parse_profile_meta(path);
        let key = (meta.region.unwrap_or_default(), meta.location);
        if picked_locations.insert(key) {
            picked.push((idx, path.clone()));
            picked_indices.insert(idx);
        }
    }

    for offset in 0..len {
        if picked.len() >= needed {
            break;
        }
        let idx = (start + offset) % len;
        if picked_indices.contains(&idx) {
            continue;
        }
        let path = &profiles[idx];
        let name = profile_filename(path);
        if used_profiles.contains(&name) {
            continue;
        }
        picked.push((idx, path.clone()));
        picked_indices.insert(idx);
    }

    picked
}

/// Compute candidate profile indices for connection or rotation.
/// When rotating (`prefer_fastest == false`), prefers:
/// 1) distinct regions different from current,
/// 2) distinct sub-locations within current region,
/// 3) remaining profiles (e.g. alternate TCP/UDP transport).
fn candidate_order(profiles: &[PathBuf], current_profile: Option<&str>, prefer_fastest: bool) -> Vec<usize> {
    let len = profiles.len();
    if len == 0 {
        return Vec::new();
    }
    if prefer_fastest || len == 1 {
        return (0..len).collect();
    }
    let Some(current) = current_profile else {
        return (0..len).collect();
    };
    let Some(pos) = profiles
        .iter()
        .position(|p| p.file_name().and_then(|n| n.to_str()) == Some(current))
    else {
        return (0..len).collect();
    };

    let current_meta = parse_profile_meta(&profiles[pos]);
    let mut order = Vec::with_capacity(len - 1);
    let mut used_indices = HashSet::with_capacity(len);
    used_indices.insert(pos);
    let mut seen_regions = HashSet::new();
    if let Some(ref r) = current_meta.region {
        seen_regions.insert(r.clone());
    }
    let mut seen_locations = HashSet::new();
    seen_locations.insert((current_meta.region.clone().unwrap_or_default(), current_meta.location));

    for offset in 1..len {
        let idx = (pos + offset) % len;
        let meta = parse_profile_meta(&profiles[idx]);
        if let Some(ref r) = meta.region
            && seen_regions.insert(r.clone())
        {
            order.push(idx);
            used_indices.insert(idx);
            seen_locations.insert((r.clone(), meta.location));
        }
    }

    for offset in 1..len {
        let idx = (pos + offset) % len;
        if used_indices.contains(&idx) {
            continue;
        }
        let meta = parse_profile_meta(&profiles[idx]);
        let key = (meta.region.unwrap_or_default(), meta.location);
        if seen_locations.insert(key) {
            order.push(idx);
            used_indices.insert(idx);
        }
    }

    for offset in 1..len {
        let idx = (pos + offset) % len;
        if used_indices.insert(idx) {
            order.push(idx);
        }
    }

    order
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
            vpn_prefer_fastest: true,
            vpn_warm_pool_size: 3,
            vpn_probe_timeout_secs: 2,
            vpn_latency_refresh_secs: 0,
            vpn_dns_over_tunnel: false,
            relay_secret: None,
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

    #[test]
    fn rank_profiles_sorts_reachable_by_latency_and_deduplicates_regions() {
        let probes = vec![
            (PathBuf::from("NCVPN-US-NYC.ovpn"), Some(Duration::from_millis(180))),
            (
                PathBuf::from("NCVPN-SG-Singapore-1.ovpn"),
                Some(Duration::from_millis(45)),
            ),
            (PathBuf::from("NCVPN-JP-Tokyo.ovpn"), None),
            (
                PathBuf::from("NCVPN-SG-Singapore-2.ovpn"),
                Some(Duration::from_millis(20)),
            ),
            (PathBuf::from("NCVPN-AE-Dubai.ovpn"), None),
        ];

        let (ranked, map, regions) = rank_profiles(probes);
        assert_eq!(
            ranked,
            vec![
                PathBuf::from("NCVPN-SG-Singapore-2.ovpn"),
                PathBuf::from("NCVPN-SG-Singapore-1.ovpn"),
                PathBuf::from("NCVPN-US-NYC.ovpn"),
                PathBuf::from("NCVPN-AE-Dubai.ovpn"),
                PathBuf::from("NCVPN-JP-Tokyo.ovpn"),
            ]
        );
        assert_eq!(map.get("NCVPN-SG-Singapore-2.ovpn"), Some(&20));
        assert_eq!(map.get("NCVPN-SG-Singapore-1.ovpn"), Some(&45));
        assert_eq!(map.get("NCVPN-US-NYC.ovpn"), Some(&180));
        assert!(!map.contains_key("NCVPN-JP-Tokyo.ovpn"));

        assert_eq!(regions.len(), 4);
        assert_eq!(regions[0].region, "SG");
        assert_eq!(regions[0].profile, "NCVPN-SG-Singapore-2.ovpn");
        assert_eq!(regions[0].latency_ms, Some(20));
        assert!(regions[0].reachable);
        assert_eq!(regions[1].region, "US");
        assert_eq!(regions[2].region, "AE");
        assert!(!regions[2].reachable);
        assert_eq!(regions[3].region, "JP");
        assert!(!regions[3].reachable);
    }

    #[test]
    fn should_switch_to_faster_applies_hysteresis() {
        assert!(should_switch_to_faster(None, 50));
        assert!(should_switch_to_faster(Some(180), 12));
        assert!(should_switch_to_faster(Some(100), 70));
        assert!(!should_switch_to_faster(Some(18), 12));
        assert!(!should_switch_to_faster(Some(50), 35));
    }

    #[test]
    fn candidate_order_handles_fastest_and_rotation_skip() {
        let profiles = vec![
            PathBuf::from("NCVPN-SG-Singapore.ovpn"),
            PathBuf::from("NCVPN-JP-Tokyo.ovpn"),
            PathBuf::from("NCVPN-US-NYC.ovpn"),
        ];
        assert_eq!(candidate_order(&profiles, None, true), vec![0, 1, 2]);
        assert_eq!(
            candidate_order(&profiles, Some("NCVPN-SG-Singapore.ovpn"), true),
            vec![0, 1, 2]
        );
        assert_eq!(
            candidate_order(&profiles, Some("NCVPN-SG-Singapore.ovpn"), false),
            vec![1, 2]
        );
        assert_eq!(
            candidate_order(&profiles, Some("NCVPN-JP-Tokyo.ovpn"), false),
            vec![2, 0]
        );
    }

    #[tokio::test]
    async fn probe_and_rank_profiles_detects_reachable_tcp_ovpn_and_ranks_unreachable_last() {
        let dir = unit_region_dir("probe-rank");
        let reachable_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reachable_port = reachable_listener.local_addr().unwrap().port();
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let ovpn_tpl = |port: u16| {
            format!(
                "client\nproto tcp-client\nremote 127.0.0.1 {port}\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"
            )
        };
        std::fs::write(dir.join("NCVPN-AA-Dead.ovpn"), ovpn_tpl(dead_port)).unwrap();
        std::fs::write(dir.join("NCVPN-SG-Live.ovpn"), ovpn_tpl(reachable_port)).unwrap();

        let mut cfg = unit_cfg(dir);
        cfg.vpn_protocol = VpnProtocol::OpenVpn;
        cfg.vpn_prefer_fastest = true;
        cfg.vpn_probe_timeout_secs = 2;
        let mgr = VpnManager::new(Arc::new(cfg));

        let ranked = mgr.probe_and_rank_profiles().await;
        assert_eq!(ranked.len(), 2);
        assert_eq!(profile_filename(&ranked[0]), "NCVPN-SG-Live.ovpn");
        assert_eq!(profile_filename(&ranked[1]), "NCVPN-AA-Dead.ovpn");

        let status = mgr.status().await;
        assert_eq!(status.get("fastest_region").and_then(Value::as_str), Some("SG"));
        assert_eq!(
            status.get("fastest_profile").and_then(Value::as_str),
            Some("NCVPN-SG-Live.ovpn")
        );
        assert!(status.get("latency_checked_at").and_then(Value::as_u64).is_some());
        let regions = status
            .get("region_latencies")
            .and_then(Value::as_array)
            .expect("region_latencies array");
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].get("reachable").and_then(Value::as_bool), Some(true));
        assert!(regions[0].get("latency_ms").and_then(Value::as_u64).is_some());
        assert_eq!(regions[1].get("reachable").and_then(Value::as_bool), Some(false));
    }

    #[test]
    fn is_egress_leaked_detects_matching_host_ip() {
        assert!(is_egress_leaked(Some("1.2.3.4"), Some("1.2.3.4")));
        assert!(!is_egress_leaked(Some("5.6.7.8"), Some("1.2.3.4")));
        assert!(!is_egress_leaked(None, Some("1.2.3.4")));
        assert!(!is_egress_leaked(Some("1.2.3.4"), None));
    }

    fn seeded_tunnel(
        profile: &str,
    ) -> (
        ActiveTunnel,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
        tokio::sync::mpsc::Sender<Vec<u8>>,
    ) {
        let (tun_tx, tx2) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let (rx2, tun_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let handle = UserspaceNetStack::spawn(IpAddr::V4("10.0.0.1".parse().unwrap()), 24, 1420, tun_rx, tun_tx);
        let tunnel = ActiveTunnel {
            protocol: "wireguard",
            profile: profile.into(),
            local_ip: IpAddr::V4("10.0.0.1".parse().unwrap()),
            netstack: handle,
            alive: Arc::new(AtomicBool::new(true)),
            shutdown_tx: watch::channel(true).0,
        };
        (tunnel, tx2, rx2)
    }

    #[tokio::test]
    async fn dial_waits_for_inflight_global_rotation_and_uses_new_tunnel() {
        let mgr = VpnManager::new(Arc::new(unit_cfg(unit_region_dir("wait-global"))));
        let (tx, rx) = watch::channel(false);
        mgr.rotation_state.lock().await.inflight = Some((tx.clone(), rx));

        let mgr_task = Arc::clone(&mgr);
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let started = Instant::now();
        let dial_task = tokio::spawn(async move { mgr_task.dial(target).await.map(|_| ()) });

        tokio::time::sleep(Duration::from_millis(80)).await;
        let (tunnel, _tx2, _rx2) = seeded_tunnel("NCVPN-SG-New.conf");
        *mgr.active.write().await = Some(tunnel);
        mgr.rotation_state.lock().await.inflight = None;
        let _ = tx.send(true);

        let err = dial_task.await.unwrap().expect_err("seeded netstack times out");
        assert!(
            started.elapsed() >= Duration::from_millis(60),
            "dial should wait for inflight rotation, elapsed {:?}",
            started.elapsed()
        );
        assert!(
            err.to_string().contains("timeout"),
            "expected dial to reach new tunnel netstack, got {err}"
        );
    }

    #[tokio::test]
    async fn dial_region_waits_for_inflight_region_rotation() {
        let dir = unit_region_dir("wait-region");
        std::fs::write(dir.join("NCVPN-SG-Singapore.conf"), "not a wireguard config\n").unwrap();
        let mgr = VpnManager::new(Arc::new(unit_cfg(dir)));
        let (tx, rx) = watch::channel(false);
        mgr.region_inflight.lock().await.insert("SG".into(), (tx.clone(), rx));

        let mgr_task = Arc::clone(&mgr);
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let started = Instant::now();
        let dial_task = tokio::spawn(async move { mgr_task.dial_region("SG", target).await.map(|_| ()) });

        tokio::time::sleep(Duration::from_millis(80)).await;
        let (tunnel, _tx2, _rx2) = seeded_tunnel("NCVPN-SG-Singapore.conf");
        mgr.region_tunnels.write().await.insert("SG".into(), tunnel);
        mgr.region_inflight.lock().await.remove("SG");
        let _ = tx.send(true);

        let err = dial_task.await.unwrap().expect_err("seeded netstack times out");
        assert!(
            started.elapsed() >= Duration::from_millis(60),
            "dial_region should wait for inflight region rotation, elapsed {:?}",
            started.elapsed()
        );
        assert!(
            err.to_string().contains("timeout"),
            "expected dial_region to reuse newly seeded tunnel, got {err}"
        );
    }

    #[tokio::test]
    async fn status_reports_rotating_and_rotating_regions() {
        let mgr = VpnManager::new(Arc::new(unit_cfg(unit_region_dir("status-rot"))));
        let (g_tx, g_rx) = watch::channel(false);
        mgr.rotation_state.lock().await.inflight = Some((g_tx, g_rx));
        let (r_tx, r_rx) = watch::channel(false);
        mgr.region_inflight.lock().await.insert("SG".into(), (r_tx, r_rx));

        let status = mgr.status().await;
        assert_eq!(status.get("rotating").and_then(Value::as_bool), Some(true));
        assert_eq!(
            status.get("rotating_regions"),
            Some(&json!(["SG"])),
            "expected rotating_regions to contain SG"
        );
    }

    #[test]
    fn select_warm_candidates_picks_distinct_regions_in_rotation_order() {
        let profiles = vec![
            PathBuf::from("NCVPN-SG-Singapore-1.conf"),
            PathBuf::from("NCVPN-SG-Singapore-2.conf"),
            PathBuf::from("NCVPN-JP-Tokyo.conf"),
            PathBuf::from("NCVPN-HK-HongKong.conf"),
            PathBuf::from("NCVPN-US-NYC.conf"),
        ];
        let used_profiles = HashSet::from(["NCVPN-SG-Singapore-1.conf".to_owned()]);
        let used_regions = HashSet::from(["SG".to_owned()]);

        let picked = select_warm_candidates(&profiles, &used_profiles, &used_regions, 1, 2);
        let names: Vec<String> = picked.iter().map(|(_, p)| profile_filename(p)).collect();
        assert_eq!(
            names,
            vec!["NCVPN-JP-Tokyo.conf", "NCVPN-HK-HongKong.conf", "NCVPN-US-NYC.conf"]
        );

        // Fallback when fewer distinct regions remain than needed.
        let small = vec![
            PathBuf::from("NCVPN-SG-1.conf"),
            PathBuf::from("NCVPN-SG-2.conf"),
            PathBuf::from("NCVPN-JP-1.conf"),
        ];
        let used_p = HashSet::from(["NCVPN-SG-1.conf".to_owned()]);
        let used_r = HashSet::from(["SG".to_owned()]);
        let picked_small = select_warm_candidates(&small, &used_p, &used_r, 1, 2);
        let small_names: Vec<String> = picked_small.iter().map(|(_, p)| profile_filename(p)).collect();
        assert_eq!(small_names, vec!["NCVPN-JP-1.conf", "NCVPN-SG-2.conf"]);
    }

    #[tokio::test]
    async fn rotate_manual_promotes_warm_standby_instantly_and_skips_dead_standby() {
        let mgr = VpnManager::new(Arc::new(unit_cfg(unit_region_dir("warm-promote"))));
        let (sg, _sg_tx, _sg_rx) = seeded_tunnel("NCVPN-SG-Singapore.conf");
        let sg_alive = Arc::clone(&sg.alive);
        *mgr.active.write().await = Some(sg);

        let (jp_dead, _jp_tx, _jp_rx) = seeded_tunnel("NCVPN-JP-Tokyo.conf");
        jp_dead.alive.store(false, Ordering::Relaxed);
        let (hk_live, _hk_tx, _hk_rx) = seeded_tunnel("NCVPN-HK-HongKong.conf");

        {
            let mut pool = mgr.standby_tunnels.lock().await;
            pool.push_back(WarmTunnel {
                profile_index: 1,
                region: Some("JP".into()),
                tunnel: jp_dead,
                exit_ip: Some("203.0.113.10".into()),
            });
            pool.push_back(WarmTunnel {
                profile_index: 2,
                region: Some("HK".into()),
                tunnel: hk_live,
                exit_ip: Some("203.0.113.99".into()),
            });
        }

        let rotated = mgr.rotate_manual("fast_rotate", true).await.unwrap();
        assert!(rotated);
        assert!(!sg_alive.load(Ordering::Relaxed), "old active should be shut down");
        assert_eq!(
            mgr.active.read().await.as_ref().map(|t| t.profile.as_str()),
            Some("NCVPN-HK-HongKong.conf")
        );
        assert_eq!(mgr.exit_ip.read().await.as_deref(), Some("203.0.113.99"));
        assert!(mgr.standby_tunnels.lock().await.is_empty(), "dead JP should be pruned");
        let history = mgr.rotations.lock().await;
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].old_profile.as_deref(), Some("NCVPN-SG-Singapore.conf"));
        assert_eq!(history[0].new_profile.as_deref(), Some("NCVPN-HK-HongKong.conf"));
    }

    #[tokio::test]
    async fn status_reports_warm_standbys_and_active_regions_count() {
        let mgr = VpnManager::new(Arc::new(unit_cfg(unit_region_dir("status-warm"))));
        let (sg, _sg_tx, _sg_rx) = seeded_tunnel("NCVPN-SG-Singapore.conf");
        let (jp, _jp_tx, _jp_rx) = seeded_tunnel("NCVPN-JP-Tokyo.conf");
        let (hk, _hk_tx, _hk_rx) = seeded_tunnel("NCVPN-HK-HongKong.conf");

        *mgr.active.write().await = Some(sg);
        {
            let mut pool = mgr.standby_tunnels.lock().await;
            pool.push_back(WarmTunnel {
                profile_index: 1,
                region: Some("JP".into()),
                tunnel: jp,
                exit_ip: Some("198.51.100.1".into()),
            });
            pool.push_back(WarmTunnel {
                profile_index: 2,
                region: Some("HK".into()),
                tunnel: hk,
                exit_ip: Some("198.51.100.2".into()),
            });
        }

        let status = mgr.status().await;
        assert_eq!(status.get("warm_pool_target").and_then(Value::as_u64), Some(3));
        assert_eq!(status.get("active_regions_count").and_then(Value::as_u64), Some(3));
        let standbys = status
            .get("warm_standbys")
            .and_then(Value::as_array)
            .expect("warm_standbys array");
        assert_eq!(standbys.len(), 2);
        assert_eq!(standbys[0].get("region").and_then(Value::as_str), Some("JP"));
        assert_eq!(standbys[1].get("region").and_then(Value::as_str), Some("HK"));
    }

    #[test]
    fn bundled_profiles_cover_all_regions_tcp_and_udp_and_parse_cleanly() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("config/profiles");
        let profiles = discover_profiles(&dir, VpnProtocol::OpenVpn);
        assert_eq!(
            profiles.len(),
            302,
            "expected 302 bundled OpenVPN profiles (151 TCP + 151 UDP)"
        );

        let mut tcp_count = 0usize;
        let mut udp_count = 0usize;
        let mut regions = HashSet::new();

        for path in &profiles {
            let name = profile_filename(path);
            let region = profile_region(path).unwrap_or_else(|| panic!("missing region code for {name}"));
            regions.insert(region);

            let parsed = OvpnProfile::from_file(path).unwrap_or_else(|e| panic!("failed to parse {name}: {e}"));
            assert!(!parsed.remotes.is_empty(), "empty remotes in {name}");
            assert!(!parsed.ca_pem.is_empty(), "empty CA PEM in {name}");

            if name.ends_with("-TCP.ovpn") {
                assert_eq!(
                    parsed.proto,
                    crate::proxy::vpn::openvpn::config::OvpnProto::Tcp,
                    "{name}"
                );
                tcp_count += 1;
            } else if name.ends_with("-UDP.ovpn") {
                assert_eq!(
                    parsed.proto,
                    crate::proxy::vpn::openvpn::config::OvpnProto::Udp,
                    "{name}"
                );
                udp_count += 1;
            } else {
                panic!("unexpected bundled profile filename: {name}");
            }
        }

        assert_eq!(tcp_count, 151);
        assert_eq!(udp_count, 151);
        assert_eq!(regions.len(), 112);
    }

    #[tokio::test]
    async fn dial_region_excludes_virtual_when_region_has_both_virtual_and_physical() {
        let dir = unit_region_dir("exclude-virtual-mixed");
        let mut cfg = unit_cfg(dir.clone());
        cfg.vpn_exclude_virtual = true;
        // Belfast (Virtual) sorts alphabetically before London (physical).
        std::fs::write(dir.join("NCVPN-UK-Belfast - Virtual-UDP.conf"), "invalid virtual\n").unwrap();
        std::fs::write(dir.join("NCVPN-UK-London-UDP.conf"), "invalid physical\n").unwrap();
        let mgr = VpnManager::new(Arc::new(cfg));
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let err = dial_region_err(&mgr, "UK", target).await;
        assert!(
            err.to_string().contains("WireGuard profile missing"),
            "expected physical profile to be attempted, got {err}"
        );
    }

    #[test]
    fn parse_profile_meta_extracts_region_location_transport_and_virtual() {
        let sg = parse_profile_meta(Path::new("NCVPN-SG-Singapore-TCP.ovpn"));
        assert_eq!(sg.region.as_deref(), Some("SG"));
        assert_eq!(sg.location, "Singapore");
        assert_eq!(sg.transport, Some("TCP"));
        assert!(!sg.is_virtual);

        let stl = parse_profile_meta(Path::new("NCVPN-US-St. Louis - Virtual-UDP.ovpn"));
        assert_eq!(stl.region.as_deref(), Some("US"));
        assert_eq!(stl.location, "St. Louis");
        assert_eq!(stl.transport, Some("UDP"));
        assert!(stl.is_virtual);

        let india = parse_profile_meta(Path::new("NCVPN-IN-Virtual-TCP.ovpn"));
        assert_eq!(india.region.as_deref(), Some("IN"));
        assert_eq!(india.location, "Virtual");
        assert_eq!(india.transport, Some("TCP"));
        assert!(india.is_virtual);
    }

    #[test]
    fn build_region_groups_groups_sub_locations_and_tcp_udp_cleanly() {
        let profiles = vec![
            PathBuf::from("NCVPN-US-New York-TCP.ovpn"),
            PathBuf::from("NCVPN-US-New York-UDP.ovpn"),
            PathBuf::from("NCVPN-US-St. Louis - Virtual-TCP.ovpn"),
            PathBuf::from("NCVPN-SG-Singapore-TCP.ovpn"),
            PathBuf::from("NCVPN-SG-Singapore-UDP.ovpn"),
        ];
        let mut lat = HashMap::new();
        lat.insert("NCVPN-SG-Singapore-UDP.ovpn".to_owned(), 18);
        lat.insert("NCVPN-SG-Singapore-TCP.ovpn".to_owned(), 25);
        lat.insert("NCVPN-US-New York-TCP.ovpn".to_owned(), 190);
        lat.insert("NCVPN-US-New York-UDP.ovpn".to_owned(), 180);

        let groups = build_region_groups(&profiles, Some(&lat));
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].region, "SG");
        assert_eq!(groups[0].sub_count, 1);
        assert_eq!(groups[0].profile_count, 2);
        assert_eq!(groups[0].best_location, "Singapore");
        assert_eq!(groups[0].best_transport, Some("UDP"));
        assert_eq!(groups[0].latency_ms, Some(18));
        assert!(groups[0].has_tcp && groups[0].has_udp);

        assert_eq!(groups[1].region, "US");
        assert_eq!(groups[1].sub_count, 2);
        assert_eq!(groups[1].profile_count, 3);
        assert_eq!(groups[1].best_location, "New York");
        assert_eq!(groups[1].best_transport, Some("UDP"));
        assert_eq!(groups[1].locations[0].tcp_latency_ms, Some(190));
        assert_eq!(groups[1].locations[0].udp_latency_ms, Some(180));
        assert!(groups[1].locations[1].is_virtual);
        assert!(!groups[1].locations[1].reachable);
    }

    #[test]
    fn candidate_order_prefers_distinct_regions_then_distinct_sub_locations() {
        let profiles = vec![
            PathBuf::from("NCVPN-US-Atlanta-TCP.ovpn"),
            PathBuf::from("NCVPN-US-Atlanta-UDP.ovpn"),
            PathBuf::from("NCVPN-US-Dallas-TCP.ovpn"),
            PathBuf::from("NCVPN-SG-Singapore-TCP.ovpn"),
            PathBuf::from("NCVPN-JP-Tokyo-TCP.ovpn"),
        ];
        // From US-Atlanta-TCP: distinct regions SG (3), JP (4) first, then US-Dallas (2), then US-Atlanta-UDP (1).
        assert_eq!(
            candidate_order(&profiles, Some("NCVPN-US-Atlanta-TCP.ovpn"), false),
            vec![3, 4, 2, 1]
        );
    }

    #[tokio::test]
    async fn switch_profile_promotes_matching_warm_standby_instantly() {
        let dir = unit_region_dir("switch-warm");
        std::fs::write(dir.join("NCVPN-SG-Singapore-TCP.conf"), "").unwrap();
        std::fs::write(dir.join("NCVPN-US-Dallas-UDP.conf"), "").unwrap();
        let mgr = VpnManager::new(Arc::new(unit_cfg(dir)));
        let (sg, _sg_tx, _sg_rx) = seeded_tunnel("NCVPN-SG-Singapore-TCP.conf");
        let sg_alive = Arc::clone(&sg.alive);
        *mgr.active.write().await = Some(sg);

        let (us, _us_tx, _us_rx) = seeded_tunnel("NCVPN-US-Dallas-UDP.conf");
        mgr.standby_tunnels.lock().await.push_back(WarmTunnel {
            profile_index: 1,
            region: Some("US".into()),
            tunnel: us,
            exit_ip: Some("198.51.100.77".into()),
        });

        let switched = mgr
            .switch_profile("NCVPN-US-Dallas-UDP.conf", "panel_switch")
            .await
            .unwrap();
        assert!(switched);
        assert!(!sg_alive.load(Ordering::Relaxed));
        assert_eq!(
            mgr.active.read().await.as_ref().map(|t| t.profile.as_str()),
            Some("NCVPN-US-Dallas-UDP.conf")
        );
        assert_eq!(mgr.exit_ip.read().await.as_deref(), Some("198.51.100.77"));
    }
}
