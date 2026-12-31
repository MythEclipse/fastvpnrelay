//! Pure native Rust VPN egress engine supporting both OpenVPN and WireGuard
//! over a shared `smoltcp` userspace TCP/IP stack.

pub mod bridge;
pub mod dns;
pub mod manager;
pub mod netstack;
pub mod openvpn;
pub mod wireguard;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, bail};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::proxy::vpn::netstack::UserspaceNetStackHandle;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {}

/// Boxed bidirectional stream opened through the native VPN tunnel.
pub type VpnStream = Box<dyn AsyncStream>;

/// Live handle to an established native VPN tunnel (OpenVPN or WireGuard).
pub struct ActiveTunnel {
    pub protocol: &'static str,
    pub profile: String,
    pub local_ip: IpAddr,
    pub netstack: UserspaceNetStackHandle,
    pub alive: Arc<AtomicBool>,
    pub shutdown_tx: watch::Sender<bool>,
}

impl ActiveTunnel {
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub fn shutdown(&self) {
        self.alive.store(false, Ordering::Relaxed);
        let _ = self.shutdown_tx.send(true);
        self.netstack.shutdown();
    }
}

/// Pluggable egress dialer used by `Relay` (production uses `VpnManager`;
/// E2E proxy tests supply an in-process loopback dialer).
pub trait EgressDialer: Send + Sync {
    fn dial(&self, target: SocketAddr) -> Pin<Box<dyn Future<Output = Result<VpnStream>> + Send + '_>>;
    fn wait_if_rotating(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    fn wait_if_region_rotating(&self, _region: &str) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
    fn rotate(&self, reason: &str, force: bool) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>>;
    fn rotate_manual(
        &self,
        reason: &str,
        bypass_cooldown: bool,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>>;
    fn optimize_fastest(&self, _reason: &str) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        Box::pin(async { Ok(false) })
    }
    fn switch_profile(&self, _target: &str, _reason: &str) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        Box::pin(async { bail!("direct profile switching is not supported by this dialer") })
    }
    fn status(&self) -> Pin<Box<dyn Future<Output = Value> + Send + '_>>;
    fn cooldown_secs(&self) -> u64;
    fn auto_rotate_enabled(&self) -> bool;
    fn protocol(&self) -> &'static str;

    /// Dial `target` through a tunnel dedicated to `region`. The region applies
    /// to this call only: implementations must not mutate the globally active
    /// tunnel or any other shared routing state. Dialers that cannot do per-region
    /// egress should return an error here rather than flipping global state.
    fn dial_region(
        &self,
        _region: &str,
        _target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<VpnStream>> + Send + '_>> {
        Box::pin(async { bail!("per-region egress is not supported by this dialer") })
    }
}
