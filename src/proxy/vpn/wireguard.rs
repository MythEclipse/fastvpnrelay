//! Pure Rust WireGuard client backend powered by `boringtun` + `smoltcp`.
//!
//! No `tun` device, `CAP_NET_ADMIN`, or external `wg-quick` binary is required.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use crate::proxy::vpn::ActiveTunnel;
use crate::proxy::vpn::netstack::UserspaceNetStack;

const DEFAULT_WG_MTU: usize = 1420;
const MAX_UDP_PACKET: usize = 2048;

/// Parsed WireGuard `.conf` profile.
#[derive(Clone, Debug)]
pub struct WireGuardProfile {
    pub name: String,
    pub private_key: [u8; 32],
    pub local_ip: IpAddr,
    pub prefix_len: u8,
    pub mtu: usize,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: String,
    pub persistent_keepalive: Option<u16>,
}

impl WireGuardProfile {
    pub fn from_file(path: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("wireguard.conf")
            .to_owned();
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading WireGuard profile {}", path.display()))?;
        Self::parse(&text, name)
    }

    pub fn parse(text: &str, name: String) -> Result<Self> {
        #[derive(Clone, Copy, PartialEq)]
        enum Section {
            None,
            Interface,
            Peer,
        }

        let mut section = Section::None;
        let mut private_key: Option<[u8; 32]> = None;
        let mut local_ip: Option<(IpAddr, u8)> = None;
        let mut mtu: usize = DEFAULT_WG_MTU;
        let mut peer_public_key: Option<[u8; 32]> = None;
        let mut preshared_key: Option<[u8; 32]> = None;
        let mut endpoint: Option<String> = None;
        let mut persistent_keepalive: Option<u16> = Some(25);

        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.eq_ignore_ascii_case("[Interface]") {
                section = Section::Interface;
                continue;
            }
            if line.eq_ignore_ascii_case("[Peer]") {
                section = Section::Peer;
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let val = val.trim();
            match (section, key.as_str()) {
                (Section::Interface, "privatekey") => {
                    private_key = Some(decode_key32(val, "PrivateKey")?);
                }
                (Section::Interface, "address") => {
                    // Prefer the first IPv4 address if multiple comma-separated CIDRs are present.
                    for part in val.split(',') {
                        let part = part.trim();
                        if let Ok(parsed) = parse_cidr(part)
                            && (local_ip.is_none() || parsed.0.is_ipv4())
                        {
                            local_ip = Some(parsed);
                            if parsed.0.is_ipv4() {
                                break;
                            }
                        }
                    }
                }
                (Section::Interface, "mtu") => {
                    mtu = val.parse::<usize>().context("invalid WireGuard MTU")?;
                }
                (Section::Peer, "publickey") => {
                    peer_public_key = Some(decode_key32(val, "PublicKey")?);
                }
                (Section::Peer, "presharedkey") => {
                    preshared_key = Some(decode_key32(val, "PresharedKey")?);
                }
                (Section::Peer, "endpoint") => {
                    endpoint = Some(val.to_owned());
                }
                (Section::Peer, "persistentkeepalive") => {
                    let secs = val.parse::<u16>().context("invalid PersistentKeepalive")?;
                    persistent_keepalive = if secs == 0 { None } else { Some(secs) };
                }
                _ => {}
            }
        }

        let private_key = private_key.context("WireGuard profile missing [Interface] PrivateKey")?;
        let (local_ip, prefix_len) = local_ip.context("WireGuard profile missing [Interface] Address")?;
        let peer_public_key = peer_public_key.context("WireGuard profile missing [Peer] PublicKey")?;
        let endpoint = endpoint.context("WireGuard profile missing [Peer] Endpoint")?;

        Ok(Self {
            name,
            private_key,
            local_ip,
            prefix_len,
            mtu,
            peer_public_key,
            preshared_key,
            endpoint,
            persistent_keepalive,
        })
    }
}

fn decode_key32(b64: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .with_context(|| format!("invalid base64 for WireGuard {field}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard {field} must decode to exactly 32 bytes"))?;
    Ok(arr)
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u8)> {
    let (ip_str, prefix_str) = match s.split_once('/') {
        Some((i, p)) => (i.trim(), Some(p.trim())),
        None => (s.trim(), None),
    };
    let ip: IpAddr = ip_str
        .parse()
        .with_context(|| format!("invalid IP address '{ip_str}'"))?;
    let default_prefix = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_str {
        Some(p) => p.parse::<u8>().with_context(|| format!("invalid CIDR prefix '{p}'"))?,
        None => default_prefix,
    };
    Ok((ip, prefix))
}

pub struct WireGuardTunnel;

impl WireGuardTunnel {
    /// Measure the protocol-native Noise handshake RTT to the WireGuard peer endpoint.
    pub async fn probe_rtt(profile: &WireGuardProfile, timeout: Duration) -> Result<Duration> {
        tokio::time::timeout(timeout, async {
            let remote: SocketAddr = tokio::net::lookup_host(&profile.endpoint)
                .await
                .with_context(|| format!("resolving WireGuard endpoint {}", profile.endpoint))?
                .next()
                .with_context(|| format!("could not resolve WireGuard endpoint {}", profile.endpoint))?;
            let bind_addr = if remote.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let socket = UdpSocket::bind(bind_addr)
                .await
                .context("binding WireGuard probe UDP socket")?;
            socket
                .connect(remote)
                .await
                .context("connecting WireGuard probe UDP socket")?;

            let private = StaticSecret::from(profile.private_key);
            let peer_pub = PublicKey::from(profile.peer_public_key);
            let index: u32 = rand::random();
            let mut tunn = Tunn::new(private, peer_pub, profile.preshared_key, None, index, None);
            let mut dst = vec![0u8; MAX_UDP_PACKET];
            let mut recv_buf = vec![0u8; MAX_UDP_PACKET];
            let TunnResult::WriteToNetwork(packet) = tunn.format_handshake_initiation(&mut dst, true) else {
                bail!("failed to format WireGuard handshake initiation");
            };

            let start = Instant::now();
            socket.send(packet).await.context("sending WireGuard probe handshake")?;
            let n = socket
                .recv(&mut recv_buf)
                .await
                .context("receiving WireGuard probe response")?;
            let rtt = start.elapsed();
            if let TunnResult::Err(err) = tunn.decapsulate(None, &recv_buf[..n], &mut dst) {
                bail!("WireGuard probe handshake error: {err:?}");
            }
            Ok(rtt)
        })
        .await
        .with_context(|| format!("WireGuard probe timeout for {}", profile.name))?
    }

    /// Resolve the peer endpoint, establish a WireGuard session, and spawn the userspace stack.
    pub async fn connect(
        profile: &WireGuardProfile,
        mtu_override: Option<usize>,
        timeout: Duration,
    ) -> Result<ActiveTunnel> {
        let remote: SocketAddr = tokio::time::timeout(timeout, tokio::net::lookup_host(&profile.endpoint))
            .await
            .context("WireGuard endpoint DNS timeout")??
            .next()
            .with_context(|| format!("could not resolve WireGuard endpoint {}", profile.endpoint))?;
        let bind_addr = if remote.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = UdpSocket::bind(bind_addr)
            .await
            .context("binding WireGuard UDP socket")?;
        socket
            .connect(remote)
            .await
            .context("connecting WireGuard UDP socket")?;
        Self::connect_with_socket(profile, socket, mtu_override, timeout).await
    }

    /// Establish a WireGuard session over an already-connected UDP socket (also used in tests).
    pub async fn connect_with_socket(
        profile: &WireGuardProfile,
        socket: UdpSocket,
        mtu_override: Option<usize>,
        timeout: Duration,
    ) -> Result<ActiveTunnel> {
        let private = StaticSecret::from(profile.private_key);
        let peer_pub = PublicKey::from(profile.peer_public_key);
        let index: u32 = rand::random();
        let mut tunn = Tunn::new(
            private,
            peer_pub,
            profile.preshared_key,
            profile.persistent_keepalive,
            index,
            None,
        );

        let mut dst = vec![0u8; MAX_UDP_PACKET];
        let mut recv_buf = vec![0u8; MAX_UDP_PACKET];

        // Perform the initial Noise_IKpsk2 handshake before reporting the tunnel ready.
        let deadline = tokio::time::Instant::now() + timeout;
        let mut established = false;
        let mut next_retry = tokio::time::Instant::now();

        while !established {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                bail!("WireGuard handshake timed out for {}", profile.name);
            }
            if now >= next_retry {
                if let TunnResult::WriteToNetwork(packet) = tunn.format_handshake_initiation(&mut dst, true) {
                    socket
                        .send(packet)
                        .await
                        .context("sending WireGuard handshake initiation")?;
                }
                next_retry = now + Duration::from_secs(2);
            }
            let wait = next_retry.min(deadline).saturating_duration_since(now);
            match tokio::time::timeout(wait, socket.recv(&mut recv_buf)).await {
                Ok(Ok(n)) => {
                    let mut src_ip = None;
                    let res = tunn.decapsulate(src_ip.take(), &recv_buf[..n], &mut dst);
                    match res {
                        TunnResult::WriteToNetwork(reply) => {
                            socket.send(reply).await.context("sending WireGuard handshake reply")?;
                            // After processing handshake response, boringtun emits a keepalive packet.
                            established = true;
                        }
                        TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {
                            established = true;
                        }
                        TunnResult::Err(err) => {
                            tracing::debug!(profile = %profile.name, error = ?err, "WireGuard handshake packet error");
                        }
                        TunnResult::Done => {}
                    }
                }
                Ok(Err(err)) => {
                    tracing::debug!(profile = %profile.name, error = %err, "WireGuard UDP recv error during handshake");
                }
                Err(_) => {}
            }
        }

        let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(512);
        let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(512);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let alive = Arc::new(AtomicBool::new(true));
        let task_alive = Arc::clone(&alive);

        let mtu = mtu_override.unwrap_or(profile.mtu);
        let netstack = UserspaceNetStack::spawn(profile.local_ip, profile.prefix_len, mtu, tun_in_rx, tun_out_tx);
        let socket = Arc::new(socket);
        let profile_name = profile.name.clone();

        tokio::spawn(async move {
            let mut udp_buf = vec![0u8; MAX_UDP_PACKET];
            let mut enc_buf = vec![0u8; MAX_UDP_PACKET];
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        break;
                    }
                    recv = socket.recv(&mut udp_buf) => {
                        match recv {
                            Ok(n) => {
                                let mut res = tunn.decapsulate(None, &udp_buf[..n], &mut enc_buf);
                                loop {
                                    match res {
                                        TunnResult::Done => break,
                                        TunnResult::WriteToNetwork(packet) => {
                                            let _ = socket.send(packet).await;
                                            res = tunn.decapsulate(None, &[], &mut enc_buf);
                                        }
                                        TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) => {
                                            let _ = tun_in_tx.try_send(data.to_vec());
                                            res = tunn.decapsulate(None, &[], &mut enc_buf);
                                        }
                                        TunnResult::Err(err) => {
                                            tracing::debug!(profile = %profile_name, error = ?err, "WireGuard decapsulate error");
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::debug!(profile = %profile_name, error = %err, "WireGuard UDP recv error");
                            }
                        }
                    }
                    pkt = tun_out_rx.recv() => {
                        match pkt {
                            Some(ip_pkt) => {
                                if let TunnResult::WriteToNetwork(encrypted) = tunn.encapsulate(&ip_pkt, &mut enc_buf) {
                                    let _ = socket.send(encrypted).await;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = tick.tick() => {
                        if let TunnResult::WriteToNetwork(packet) = tunn.update_timers(&mut enc_buf) {
                            let _ = socket.send(packet).await;
                        }
                    }
                }
            }
            task_alive.store(false, Ordering::Relaxed);
        });

        Ok(ActiveTunnel {
            protocol: "wireguard",
            profile: profile.name.clone(),
            local_ip: profile.local_ip,
            netstack,
            alive,
            shutdown_tx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wireguard_conf() {
        let priv_key = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let pub_key = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        let psk = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        let conf = format!(
            r#"
[Interface]
PrivateKey = {priv_key}
Address = 10.66.0.2/32, fd00::2/128
MTU = 1380

[Peer]
PublicKey = {pub_key}
PresharedKey = {psk}
Endpoint = 203.0.113.1:51820
PersistentKeepalive = 15
"#
        );
        let parsed = WireGuardProfile::parse(&conf, "test.conf".into()).unwrap();
        assert_eq!(parsed.local_ip, "10.66.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.prefix_len, 32);
        assert_eq!(parsed.mtu, 1380);
        assert_eq!(parsed.endpoint, "203.0.113.1:51820");
        assert_eq!(parsed.persistent_keepalive, Some(15));
        assert!(parsed.preshared_key.is_some());
    }
}
