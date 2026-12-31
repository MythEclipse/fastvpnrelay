//! Pure Rust OpenVPN v2 client backend (`rustls` control channel + `smoltcp` userspace stack).

pub mod config;
pub mod crypto;
pub mod proto;

use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rustls::pki_types::ServerName;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

use crate::proxy::vpn::ActiveTunnel;
use crate::proxy::vpn::netstack::UserspaceNetStack;
use crate::proxy::vpn::openvpn::config::{CipherKind, OvpnProfile, OvpnProto};
use crate::proxy::vpn::openvpn::crypto::{
    DataChannelCipher, OVPN_PING_PAYLOAD, TlsAuthState, TlsCryptState, derive_key_expansion, derive_master_secret,
};
use crate::proxy::vpn::openvpn::proto::{
    OvpnCaVerifier, OvpnTransport, P_ACK_V1, P_CONTROL_HARD_RESET_CLIENT_V2, P_CONTROL_HARD_RESET_SERVER_V2,
    P_CONTROL_SOFT_RESET_V1, P_CONTROL_V1, P_DATA_V1, P_DATA_V2, PushOptions, build_key_method_2_payload,
};

const MAX_OVPN_PACKET: usize = 4096;

pub struct OpenVpnTunnel;

impl OpenVpnTunnel {
    /// Measure the protocol-native RTT across up to the first 2 remotes in `profile`,
    /// bounded by `timeout` total and returning on the first reachable remote.
    pub async fn probe_rtt(profile: &OvpnProfile, timeout: Duration) -> Result<Duration> {
        let deadline = Instant::now() + timeout;
        let mut last_err = None;
        for remote in profile.remotes.iter().take(2) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match Self::probe_remote_rtt(profile, remote, remaining).await {
                Ok(rtt) => return Ok(rtt),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no reachable remotes in {}", profile.name)))
    }

    async fn probe_remote_rtt(
        profile: &OvpnProfile,
        remote: &config::OvpnRemote,
        timeout: Duration,
    ) -> Result<Duration> {
        tokio::time::timeout(timeout, async {
            let addr_str = format!("{}:{}", remote.host, remote.port);
            let addr = tokio::net::lookup_host(&addr_str)
                .await
                .with_context(|| format!("resolving OpenVPN remote {addr_str}"))?
                .find(|a| a.is_ipv4())
                .with_context(|| format!("no IPv4 address for {addr_str}"))?;

            match profile.effective_proto(remote) {
                OvpnProto::Tcp => {
                    let start = Instant::now();
                    let stream = TcpStream::connect(addr)
                        .await
                        .with_context(|| format!("TCP connecting to OpenVPN {addr}"))?;
                    let rtt = start.elapsed();
                    drop(stream);
                    Ok(rtt)
                }
                OvpnProto::Udp => {
                    let sock = UdpSocket::bind("0.0.0.0:0").await?;
                    sock.connect(addr).await?;
                    let tls_auth = profile
                        .tls_auth_key
                        .as_ref()
                        .map(|k| TlsAuthState::new(k, profile.auth, profile.key_direction));
                    let tls_crypt = profile.tls_crypt_key.as_ref().map(TlsCryptState::new);
                    let client_sid: [u8; 8] = rand::random();
                    let mut replay_id: u32 = 1;
                    let start_ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    let reset_pkt = encode_control_packet(
                        P_CONTROL_HARD_RESET_CLIENT_V2,
                        0,
                        &client_sid,
                        &[],
                        None,
                        Some(0),
                        &[],
                        tls_auth.as_ref(),
                        tls_crypt.as_ref(),
                        &mut replay_id,
                        start_ts,
                    );
                    let mut recv_buf = [0u8; MAX_OVPN_PACKET];
                    let start = Instant::now();
                    sock.send(&reset_pkt).await?;
                    loop {
                        let n = sock.recv(&mut recv_buf).await?;
                        if let Ok(decoded) =
                            decode_control_packet(&recv_buf[..n], tls_auth.as_ref(), tls_crypt.as_ref())
                            && decoded.opcode == P_CONTROL_HARD_RESET_SERVER_V2
                        {
                            return Ok(start.elapsed());
                        }
                    }
                }
            }
        })
        .await
        .with_context(|| format!("OpenVPN probe timeout for {}:{}", remote.host, remote.port))?
    }

    /// Connect to the first reachable remote in `profile`, complete TLS + `key_method=2` + `PUSH_REPLY`,
    /// and spawn the userspace `smoltcp` netstack + encrypted data-channel pump.
    pub async fn connect(
        profile: &OvpnProfile,
        credentials: Option<&(String, String)>,
        mtu_override: Option<usize>,
        timeout: Duration,
    ) -> Result<ActiveTunnel> {
        let deadline = Instant::now() + timeout;
        let candidates: Vec<_> = profile.remotes.iter().take(3).collect();
        let last_idx = candidates.len().saturating_sub(1);
        let mut last_err = None;
        for (i, remote) in candidates.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let per_remote_timeout = if i == last_idx {
                remaining
            } else {
                remaining.min(Duration::from_secs(10))
            };
            match tokio::time::timeout(
                per_remote_timeout,
                Self::connect_remote(profile, remote, credentials, mtu_override),
            )
            .await
            {
                Ok(Ok(tunnel)) => return Ok(tunnel),
                Ok(Err(err)) => {
                    tracing::warn!(profile = %profile.name, remote = %remote.host, port = remote.port, error = %err, "OpenVPN remote failed");
                    last_err = Some(err);
                }
                Err(_) => {
                    tracing::warn!(profile = %profile.name, remote = %remote.host, port = remote.port, "OpenVPN remote timed out");
                    last_err = Some(anyhow::anyhow!(
                        "OpenVPN connect timeout for {}:{}",
                        remote.host,
                        remote.port
                    ));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no reachable remotes in {}", profile.name)))
    }

    #[allow(deprecated)]
    async fn connect_remote(
        profile: &OvpnProfile,
        remote: &config::OvpnRemote,
        credentials: Option<&(String, String)>,
        mtu_override: Option<usize>,
    ) -> Result<ActiveTunnel> {
        let addr_str = format!("{}:{}", remote.host, remote.port);
        let addr = tokio::net::lookup_host(&addr_str)
            .await
            .with_context(|| format!("resolving OpenVPN remote {addr_str}"))?
            .find(|a| a.is_ipv4())
            .with_context(|| format!("no IPv4 address for {addr_str}"))?;

        let mut transport = match profile.effective_proto(remote) {
            OvpnProto::Tcp => {
                let stream = TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("TCP connecting to OpenVPN {addr}"))?;
                crate::proxy::relay::configure_stream(&stream);
                OvpnTransport::Tcp(stream)
            }
            OvpnProto::Udp => {
                let sock = UdpSocket::bind("0.0.0.0:0").await?;
                sock.connect(addr).await?;
                OvpnTransport::Udp(sock)
            }
        };

        let tls_auth = profile
            .tls_auth_key
            .as_ref()
            .map(|k| TlsAuthState::new(k, profile.auth, profile.key_direction));
        let tls_crypt = profile.tls_crypt_key.as_ref().map(TlsCryptState::new);

        let client_sid: [u8; 8] = rand::random();
        let mut next_msg_id: u32 = 0;
        let mut replay_id: u32 = 1;
        let start_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;

        // 1. Hard reset handshake.
        let reset_pkt = encode_control_packet(
            P_CONTROL_HARD_RESET_CLIENT_V2,
            0,
            &client_sid,
            &[],
            None,
            Some(next_msg_id),
            &[],
            tls_auth.as_ref(),
            tls_crypt.as_ref(),
            &mut replay_id,
            start_ts,
        );
        next_msg_id += 1;
        transport.send_packet(&reset_pkt).await?;

        let mut recv_buf = vec![0u8; MAX_OVPN_PACKET];
        let server_sid = loop {
            let n = transport.recv_packet(&mut recv_buf).await?;
            let decoded = decode_control_packet(&recv_buf[..n], tls_auth.as_ref(), tls_crypt.as_ref())?;
            if decoded.opcode == P_CONTROL_HARD_RESET_SERVER_V2 {
                if let Some(mid) = decoded.msg_id {
                    let ack = encode_ack_packet(
                        &client_sid,
                        &decoded.session_id,
                        &[mid],
                        tls_auth.as_ref(),
                        tls_crypt.as_ref(),
                        &mut replay_id,
                        start_ts,
                    );
                    transport.send_packet(&ack).await?;
                }
                break decoded.session_id;
            }
        };

        // 2. TLS handshake over P_CONTROL_V1.
        let verifier = OvpnCaVerifier::from_pem(&profile.ca_pem)?;
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let server_name = ServerName::try_from(remote.host.clone())
            .or_else(|_| ServerName::try_from("openvpn.server".to_owned()))
            .context("invalid OpenVPN server name")?;
        let mut tls = rustls::ClientConnection::new(Arc::new(tls_cfg), server_name)?;

        let mut tls_out = Vec::new();
        while tls.is_handshaking() {
            if tls.wants_write() {
                tls_out.clear();
                tls.write_tls(&mut tls_out)?;
                for chunk in tls_out.chunks(1100) {
                    let pkt = encode_control_packet(
                        P_CONTROL_V1,
                        0,
                        &client_sid,
                        &[],
                        None,
                        Some(next_msg_id),
                        chunk,
                        tls_auth.as_ref(),
                        tls_crypt.as_ref(),
                        &mut replay_id,
                        start_ts,
                    );
                    next_msg_id += 1;
                    transport.send_packet(&pkt).await?;
                }
            }
            if tls.is_handshaking() {
                let n = transport.recv_packet(&mut recv_buf).await?;
                let decoded = decode_control_packet(&recv_buf[..n], tls_auth.as_ref(), tls_crypt.as_ref())?;
                if let Some(mid) = decoded.msg_id {
                    let ack = encode_ack_packet(
                        &client_sid,
                        &server_sid,
                        &[mid],
                        tls_auth.as_ref(),
                        tls_crypt.as_ref(),
                        &mut replay_id,
                        start_ts,
                    );
                    transport.send_packet(&ack).await?;
                }
                if decoded.opcode == P_CONTROL_V1 && !decoded.payload.is_empty() {
                    let mut cursor = decoded.payload.as_slice();
                    tls.read_tls(&mut cursor)?;
                    tls.process_new_packets()?;
                }
            }
        }

        // 3. key_method = 2 key material exchange.
        let pre_master: [u8; 48] = rand::random();
        let client_r1: [u8; 32] = rand::random();
        let client_r2: [u8; 32] = rand::random();
        let (user, pass) = credentials.cloned().unwrap_or_default();
        let negotiated_hint = match profile.data_ciphers.first().copied().unwrap_or(profile.cipher) {
            CipherKind::Aes256Gcm => "AES-256-GCM",
            CipherKind::Aes128Gcm => "AES-128-GCM",
            CipherKind::ChaCha20Poly1305 => "CHACHA20-POLY1305",
            CipherKind::Aes256Cbc => "AES-256-CBC",
            CipherKind::Aes128Cbc => "AES-128-CBC",
        };
        let km2 = build_key_method_2_payload(
            &pre_master,
            &client_r1,
            &client_r2,
            &user,
            &pass,
            negotiated_hint,
            profile.effective_proto(remote),
        );
        tls.writer().write_all(&km2)?;
        send_tls_control(
            &mut tls,
            &mut transport,
            &client_sid,
            &mut next_msg_id,
            tls_auth.as_ref(),
            tls_crypt.as_ref(),
            &mut replay_id,
            start_ts,
        )
        .await?;

        let server_km2 = read_tls_plaintext(
            &mut tls,
            &mut transport,
            &client_sid,
            &server_sid,
            tls_auth.as_ref(),
            tls_crypt.as_ref(),
            &mut replay_id,
            start_ts,
            &mut recv_buf,
        )
        .await?;
        if server_km2.len() < 5 + 64 {
            bail!("server key_method=2 response too short ({} bytes)", server_km2.len());
        }
        let server_r1: [u8; 32] = server_km2[5..37].try_into().unwrap();
        let server_r2: [u8; 32] = server_km2[37..69].try_into().unwrap();

        let master = derive_master_secret(&pre_master, &client_r1, &server_r1);
        let key_material = derive_key_expansion(&master, &client_r2, &server_r2, &client_sid, &server_sid);

        // 4. Request pushed options (ifconfig, cipher, peer-id, mtu, ping).
        tls.writer().write_all(b"PUSH_REQUEST\0")?;
        send_tls_control(
            &mut tls,
            &mut transport,
            &client_sid,
            &mut next_msg_id,
            tls_auth.as_ref(),
            tls_crypt.as_ref(),
            &mut replay_id,
            start_ts,
        )
        .await?;

        let push_bytes = read_tls_plaintext(
            &mut tls,
            &mut transport,
            &client_sid,
            &server_sid,
            tls_auth.as_ref(),
            tls_crypt.as_ref(),
            &mut replay_id,
            start_ts,
            &mut recv_buf,
        )
        .await?;
        let push_text = String::from_utf8_lossy(&push_bytes);
        let push_opts = PushOptions::parse_reply(&push_text)?;
        let local_ip: IpAddr = push_opts
            .local_ip
            .context("OpenVPN PUSH_REPLY did not contain ifconfig IP")?;
        let cipher_kind = push_opts
            .cipher
            .unwrap_or_else(|| profile.data_ciphers.first().copied().unwrap_or(profile.cipher));
        let peer_id = push_opts.peer_id;
        let mtu = mtu_override.or(push_opts.tun_mtu).unwrap_or(profile.tun_mtu);
        let ping_secs = push_opts.ping_secs.unwrap_or(10).max(5);
        let compression = push_opts.compression;

        tracing::info!(
            profile = %profile.name,
            local_ip = %local_ip,
            cipher = ?cipher_kind,
            peer_id = ?peer_id,
            compression = ?compression,
            push_reply = %push_text.trim_end_matches('\0'),
            "OpenVPN tunnel established"
        );

        let cipher = Arc::new(DataChannelCipher::new(cipher_kind, profile.auth, &key_material));
        let data_header: Vec<u8> = if let Some(pid) = peer_id {
            let b = pid.to_be_bytes();
            vec![P_DATA_V2 << 3, b[1], b[2], b[3]]
        } else {
            vec![P_DATA_V1 << 3]
        };

        let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(32);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let alive = Arc::new(AtomicBool::new(true));

        let netstack = UserspaceNetStack::spawn(local_ip, push_opts.prefix_len, mtu, tun_in_rx, tun_out_tx);
        let (mut reader, mut writer) = transport.into_split();

        // Dedicated TX task (never cancels RX reads).
        let tx_cipher = Arc::clone(&cipher);
        let tx_header = data_header;
        let tx_alive = Arc::clone(&alive);
        let tx_shutdown_tx = shutdown_tx.clone();
        let tx_profile = profile.name.clone();
        tokio::spawn(async move {
            let mut ping_tick = tokio::time::interval(Duration::from_secs(ping_secs));
            ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let is_tcp = writer.is_tcp();
            let mut tx_buf = Vec::with_capacity(32_768);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    pkt = tun_out_rx.recv() => {
                        let Some(first) = pkt else { break };
                        if is_tcp {
                            tx_buf.clear();
                            let framed = compression.wrap(&first);
                            let len_pos = tx_buf.len();
                            tx_buf.extend_from_slice(&[0, 0]);
                            if tx_cipher.encrypt_into(&tx_header, &framed, &mut tx_buf).is_ok() {
                                let plen = (tx_buf.len() - len_pos - 2) as u16;
                                tx_buf[len_pos..len_pos + 2].copy_from_slice(&plen.to_be_bytes());
                            } else {
                                tx_buf.truncate(len_pos);
                            }
                            // Batch up to 16 additional ready packets into one write syscall.
                            for _ in 0..16 {
                                if tx_buf.len() >= 28_672 {
                                    break;
                                }
                                let Ok(next) = tun_out_rx.try_recv() else { break };
                                let framed = compression.wrap(&next);
                                let lp = tx_buf.len();
                                tx_buf.extend_from_slice(&[0, 0]);
                                if tx_cipher.encrypt_into(&tx_header, &framed, &mut tx_buf).is_ok() {
                                    let plen = (tx_buf.len() - lp - 2) as u16;
                                    tx_buf[lp..lp + 2].copy_from_slice(&plen.to_be_bytes());
                                } else {
                                    tx_buf.truncate(lp);
                                }
                            }
                            if !tx_buf.is_empty()
                                && let Err(err) = writer.write_raw(&tx_buf).await
                            {
                                tracing::warn!(profile = %tx_profile, error = %err, "OpenVPN TX send failed");
                                break;
                            }
                        } else {
                            let framed = compression.wrap(&first);
                            tx_buf.clear();
                            if tx_cipher.encrypt_into(&tx_header, &framed, &mut tx_buf).is_ok()
                                && let Err(err) = writer.send_packet(&tx_buf).await
                            {
                                tracing::warn!(profile = %tx_profile, error = %err, "OpenVPN TX send failed");
                                break;
                            }
                        }
                    }
                    ctrl = ctrl_rx.recv() => {
                        let Some(pkt) = ctrl else { break };
                        if let Err(err) = writer.send_packet(&pkt).await {
                            tracing::warn!(profile = %tx_profile, error = %err, "OpenVPN control ACK send failed");
                            break;
                        }
                    }
                    _ = ping_tick.tick() => {
                        let framed = compression.wrap(&OVPN_PING_PAYLOAD);
                        if let Ok(enc) = tx_cipher.encrypt(&tx_header, &framed)
                            && let Err(err) = writer.send_packet(&enc).await
                        {
                            tracing::warn!(profile = %tx_profile, error = %err, "OpenVPN keepalive send failed");
                            break;
                        }
                    }
                }
            }
            tx_alive.store(false, Ordering::Relaxed);
            let _ = tx_shutdown_tx.send(true);
        });

        // Dedicated RX task: `read_exact` is never cancelled by TX or timers.
        let rx_cipher = Arc::clone(&cipher);
        let rx_alive = Arc::clone(&alive);
        let rx_shutdown_tx = shutdown_tx.clone();
        let rx_profile = profile.name.clone();
        tokio::spawn(async move {
            let mut decrypt_errors: u32 = 0;
            loop {
                let n = match reader.recv_packet(&mut recv_buf).await {
                    Ok(n) => n,
                    Err(err) => {
                        if rx_alive.load(Ordering::Relaxed) {
                            tracing::warn!(profile = %rx_profile, error = %err, "OpenVPN RX closed");
                        }
                        break;
                    }
                };
                if n == 0 {
                    continue;
                }
                let op = recv_buf[0] >> 3;
                match op {
                    P_DATA_V2 if n > 4 => {
                        let hdr = &recv_buf[..4];
                        match rx_cipher.decrypt(hdr, &recv_buf[4..n]) {
                            Ok(pt) => {
                                let inner = compression.unwrap(&pt);
                                if inner != OVPN_PING_PAYLOAD && tun_in_tx.send(inner.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                decrypt_errors += 1;
                                if decrypt_errors <= 5 {
                                    tracing::warn!(profile = %rx_profile, opcode = op, len = n, error = %err, "OpenVPN data decrypt failed");
                                }
                            }
                        }
                    }
                    P_DATA_V1 if n > 1 => {
                        let hdr = &recv_buf[..1];
                        match rx_cipher.decrypt(hdr, &recv_buf[1..n]) {
                            Ok(pt) => {
                                let inner = compression.unwrap(&pt);
                                if inner != OVPN_PING_PAYLOAD && tun_in_tx.send(inner.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                decrypt_errors += 1;
                                if decrypt_errors <= 5 {
                                    tracing::warn!(profile = %rx_profile, opcode = op, len = n, error = %err, "OpenVPN data decrypt failed");
                                }
                            }
                        }
                    }
                    P_CONTROL_V1 => {
                        if let Ok(decoded) =
                            decode_control_packet(&recv_buf[..n], tls_auth.as_ref(), tls_crypt.as_ref())
                            && let Some(mid) = decoded.msg_id
                        {
                            let ack = encode_ack_packet(
                                &client_sid,
                                &server_sid,
                                &[mid],
                                tls_auth.as_ref(),
                                tls_crypt.as_ref(),
                                &mut replay_id,
                                start_ts,
                            );
                            let _ = ctrl_tx.try_send(ack);
                        }
                    }
                    P_CONTROL_SOFT_RESET_V1 => {
                        tracing::info!(profile = %rx_profile, "OpenVPN soft reset received");
                    }
                    _ => {}
                }
            }
            rx_alive.store(false, Ordering::Relaxed);
            let _ = rx_shutdown_tx.send(true);
        });

        Ok(ActiveTunnel {
            protocol: "openvpn",
            profile: profile.name.clone(),
            local_ip,
            netstack,
            alive,
            shutdown_tx,
        })
    }
}

struct DecodedControl {
    opcode: u8,
    session_id: [u8; 8],
    msg_id: Option<u32>,
    payload: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn encode_control_packet(
    opcode: u8,
    key_id: u8,
    session_id: &[u8; 8],
    acks: &[u32],
    remote_sid: Option<&[u8; 8]>,
    msg_id: Option<u32>,
    payload: &[u8],
    tls_auth: Option<&TlsAuthState>,
    tls_crypt: Option<&TlsCryptState>,
    replay_id: &mut u32,
    timestamp: u32,
) -> Vec<u8> {
    let header_byte = (opcode << 3) | (key_id & 0x07);
    let mut header = Vec::with_capacity(9);
    header.push(header_byte);
    header.extend_from_slice(session_id);

    let mut body = Vec::with_capacity(32 + payload.len());
    body.push(acks.len() as u8);
    for ack in acks {
        body.extend_from_slice(&ack.to_be_bytes());
    }
    if !acks.is_empty()
        && let Some(rsid) = remote_sid
    {
        body.extend_from_slice(rsid);
    }
    if let Some(mid) = msg_id {
        body.extend_from_slice(&mid.to_be_bytes());
    }
    body.extend_from_slice(payload);

    let rid = *replay_id;
    *replay_id = replay_id.wrapping_add(1).max(1);
    let mut replay = [0u8; 8];
    replay[..4].copy_from_slice(&rid.to_be_bytes());
    replay[4..].copy_from_slice(&timestamp.to_be_bytes());

    if let Some(crypt) = tls_crypt {
        let mut h = Vec::with_capacity(17);
        h.extend_from_slice(&header);
        h.extend_from_slice(&replay);
        return crypt.wrap(&h, &body);
    }
    if let Some(auth) = tls_auth {
        let mut signed_body = Vec::with_capacity(8 + body.len());
        signed_body.extend_from_slice(&replay);
        signed_body.extend_from_slice(&body);
        let tag = auth.sign(&header, &signed_body);
        let mut out = Vec::with_capacity(header.len() + tag.len() + signed_body.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&signed_body);
        return out;
    }

    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    out
}

fn encode_ack_packet(
    client_sid: &[u8; 8],
    server_sid: &[u8; 8],
    acks: &[u32],
    tls_auth: Option<&TlsAuthState>,
    tls_crypt: Option<&TlsCryptState>,
    replay_id: &mut u32,
    timestamp: u32,
) -> Vec<u8> {
    encode_control_packet(
        P_ACK_V1,
        0,
        client_sid,
        acks,
        Some(server_sid),
        None,
        &[],
        tls_auth,
        tls_crypt,
        replay_id,
        timestamp,
    )
}

fn decode_control_packet(
    pkt: &[u8],
    tls_auth: Option<&TlsAuthState>,
    tls_crypt: Option<&TlsCryptState>,
) -> Result<DecodedControl> {
    if pkt.len() < 9 {
        bail!("OpenVPN control packet too short");
    }
    let opcode = pkt[0] >> 3;
    let session_id: [u8; 8] = pkt[1..9].try_into().unwrap();
    let rest = &pkt[9..];

    let body = if let Some(crypt) = tls_crypt {
        if rest.len() < 8 + 32 {
            bail!("OpenVPN tls-crypt control packet too short");
        }
        let header_and_replay = &pkt[..17];
        crypt.unwrap(header_and_replay, &rest[8..])?
    } else if let Some(auth) = tls_auth {
        let tag_len = auth.tag_len();
        if rest.len() < tag_len + 8 {
            bail!("OpenVPN tls-auth control packet too short");
        }
        let tag = &rest[..tag_len];
        let signed = &rest[tag_len..];
        if !auth.verify(tag, &pkt[..9], signed) {
            bail!("OpenVPN tls-auth HMAC mismatch");
        }
        signed[8..].to_vec()
    } else {
        rest.to_vec()
    };

    if body.is_empty() {
        return Ok(DecodedControl {
            opcode,
            session_id,
            msg_id: None,
            payload: Vec::new(),
        });
    }
    let ack_count = body[0] as usize;
    let mut off = 1 + ack_count * 4;
    if ack_count > 0 {
        off += 8; // remote session id
    }
    if off > body.len() {
        bail!("OpenVPN control packet ack overflow");
    }
    let (msg_id, payload) = if opcode == P_ACK_V1 || off + 4 > body.len() {
        (None, Vec::new())
    } else {
        let mid = u32::from_be_bytes(body[off..off + 4].try_into().unwrap());
        (Some(mid), body[off + 4..].to_vec())
    };
    Ok(DecodedControl {
        opcode,
        session_id,
        msg_id,
        payload,
    })
}

#[allow(clippy::too_many_arguments)]
async fn send_tls_control(
    tls: &mut rustls::ClientConnection,
    transport: &mut OvpnTransport,
    client_sid: &[u8; 8],
    next_msg_id: &mut u32,
    tls_auth: Option<&TlsAuthState>,
    tls_crypt: Option<&TlsCryptState>,
    replay_id: &mut u32,
    start_ts: u32,
) -> Result<()> {
    let mut out = Vec::new();
    while tls.wants_write() {
        out.clear();
        tls.write_tls(&mut out)?;
        for chunk in out.chunks(1100) {
            let pkt = encode_control_packet(
                P_CONTROL_V1,
                0,
                client_sid,
                &[],
                None,
                Some(*next_msg_id),
                chunk,
                tls_auth,
                tls_crypt,
                replay_id,
                start_ts,
            );
            *next_msg_id += 1;
            transport.send_packet(&pkt).await?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn read_tls_plaintext(
    tls: &mut rustls::ClientConnection,
    transport: &mut OvpnTransport,
    client_sid: &[u8; 8],
    server_sid: &[u8; 8],
    tls_auth: Option<&TlsAuthState>,
    tls_crypt: Option<&TlsCryptState>,
    replay_id: &mut u32,
    start_ts: u32,
    recv_buf: &mut [u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let n = transport.recv_packet(recv_buf).await?;
        let decoded = decode_control_packet(&recv_buf[..n], tls_auth, tls_crypt)?;
        if let Some(mid) = decoded.msg_id {
            let ack = encode_ack_packet(client_sid, server_sid, &[mid], tls_auth, tls_crypt, replay_id, start_ts);
            transport.send_packet(&ack).await?;
        }
        if decoded.opcode == P_CONTROL_V1 && !decoded.payload.is_empty() {
            let mut cursor = decoded.payload.as_slice();
            tls.read_tls(&mut cursor)?;
            tls.process_new_packets()?;
            loop {
                match tls.reader().read(&mut tmp) {
                    Ok(0) => break,
                    Ok(k) => out.extend_from_slice(&tmp[..k]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                }
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
    }
}
