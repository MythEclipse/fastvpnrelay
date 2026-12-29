//! Shared userspace TCP/IP stack (`smoltcp`) used by both WireGuard and OpenVPN.
//!
//! Decrypted L3 IP packets flow between the VPN transport task and `ChannelDevice`
//! via bounded `tokio::sync::mpsc` channels. Callers open outbound TCP connections
//! through [`UserspaceNetStackHandle::connect`], which returns a standard
//! `tokio::io::AsyncRead + AsyncWrite` stream ([`NetTcpStream`]).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};

const TCP_RX_BUF: usize = 262_144;
const TCP_TX_BUF: usize = 262_144;
const MAX_BUFFERED_WRITE: usize = 524_288;
const EPHEMERAL_START: u16 = 49_152;
const EPHEMERAL_END: u16 = 65_535;
const DEFAULT_MTU: usize = 1420;

/// In-memory L3 IP device backed by `VecDeque` packet queues.
struct ChannelDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl ChannelDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.max(576),
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for ChannelDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct StreamShared {
    rx: VecDeque<u8>,
    tx: VecDeque<u8>,
    write_closed: bool,
    peer_closed: bool,
    reset: bool,
    dropped: bool,
    read_waker: Option<std::task::Waker>,
    write_waker: Option<std::task::Waker>,
}

impl StreamShared {
    fn new() -> Self {
        Self {
            rx: VecDeque::with_capacity(16_384),
            tx: VecDeque::with_capacity(16_384),
            write_closed: false,
            peer_closed: false,
            reset: false,
            dropped: false,
            read_waker: None,
            write_waker: None,
        }
    }
}

struct ActiveSocket {
    port: u16,
    shared: Arc<Mutex<StreamShared>>,
    connect_tx: Option<oneshot::Sender<Result<()>>>,
}

enum NetCmd {
    Connect {
        target: SocketAddr,
        reply: oneshot::Sender<Result<NetTcpStream>>,
    },
    Shutdown,
}

/// Async TCP stream running over the userspace `smoltcp` stack.
pub struct NetTcpStream {
    shared: Arc<Mutex<StreamShared>>,
    notify: Arc<Notify>,
}

impl AsyncRead for NetTcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        if !shared.rx.is_empty() {
            let max = buf.remaining().min(shared.rx.len());
            let (first, second) = shared.rx.as_slices();
            let take_first = max.min(first.len());
            buf.put_slice(&first[..take_first]);
            if take_first < max {
                buf.put_slice(&second[..max - take_first]);
            }
            shared.rx.drain(..max);
            self.notify.notify_one();
            return Poll::Ready(Ok(()));
        }
        if shared.reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "VPN TCP connection reset",
            )));
        }
        if shared.peer_closed {
            return Poll::Ready(Ok(()));
        }
        shared.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for NetTcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        if shared.reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VPN TCP connection reset",
            )));
        }
        if shared.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VPN TCP write half closed",
            )));
        }
        let avail = MAX_BUFFERED_WRITE.saturating_sub(shared.tx.len());
        if avail == 0 {
            shared.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let to_write = buf.len().min(avail);
        shared.tx.extend(&buf[..to_write]);
        self.notify.notify_one();
        Poll::Ready(Ok(to_write))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        shared.write_closed = true;
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for NetTcpStream {
    fn drop(&mut self) {
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        shared.dropped = true;
        shared.write_closed = true;
        self.notify.notify_one();
    }
}

/// Handle to a running userspace TCP/IP stack.
#[derive(Clone)]
pub struct UserspaceNetStackHandle {
    cmd_tx: mpsc::Sender<NetCmd>,
    local_ip: IpAddr,
}

impl UserspaceNetStackHandle {
    pub fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    /// Open a TCP connection to `target` through the VPN tunnel.
    pub async fn connect(&self, target: SocketAddr, timeout: Duration) -> Result<NetTcpStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(NetCmd::Connect {
                target,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("VPN netstack closed"))?;
        tokio::time::timeout(timeout, reply_rx)
            .await
            .context("VPN TCP connect timeout")?
            .map_err(|_| anyhow::anyhow!("VPN netstack dropped connect request"))?
    }

    /// Gracefully stop the userspace netstack reactor.
    pub fn shutdown(&self) {
        let _ = self.cmd_tx.try_send(NetCmd::Shutdown);
    }

    /// Probe the current public exit IP through this tunnel using `api.ipify.org`.
    /// DNS is resolved over the tunnel itself so host OS DNS never leaks.
    pub async fn probe_exit_ip(&self) -> Result<String> {
        let mut ip: Option<SocketAddr> = None;
        for dns_ip in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        ] {
            if let Ok(mut dns_stream) = self.connect(dns_ip, Duration::from_secs(4)).await
                && let Ok(Ok((addrs, _))) = tokio::time::timeout(
                    Duration::from_secs(4),
                    crate::proxy::vpn::dns::resolve_via_stream(&mut dns_stream, "api.ipify.org"),
                )
                .await
                && let Some(v4) = addrs.into_iter().next()
            {
                ip = Some(SocketAddr::new(IpAddr::V4(v4), 80));
                break;
            }
        }
        let ip = ip.context("could not resolve api.ipify.org over VPN tunnel")?;
        let mut stream = self.connect(ip, Duration::from_secs(6)).await?;
        let req = b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\nUser-Agent: fastvpnrelay\r\n\r\n";
        stream.write_all(req).await?;
        stream.flush().await?;
        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 || buf.len() > 4096 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok::<(), io::Error>(())
        })
        .await
        .context("ipify read timeout")??;
        let text = String::from_utf8_lossy(&buf);
        let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&text).trim();
        if body.parse::<IpAddr>().is_err() {
            bail!("unexpected ipify response: {body}");
        }
        Ok(body.to_owned())
    }
}

pub struct UserspaceNetStack;

impl UserspaceNetStack {
    /// Spawn a userspace `smoltcp` TCP/IP stack attached to decrypted IP packet channels.
    pub fn spawn(
        local_ip: IpAddr,
        prefix_len: u8,
        mtu: usize,
        mut tun_rx: mpsc::Receiver<Vec<u8>>,
        tun_tx: mpsc::Sender<Vec<u8>>,
    ) -> UserspaceNetStackHandle {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetCmd>(128);
        let notify = Arc::new(Notify::new());
        let reactor_notify = Arc::clone(&notify);
        let mtu = if mtu == 0 { DEFAULT_MTU } else { mtu };

        tokio::spawn(async move {
            let mut device = ChannelDevice::new(mtu);
            let mut iface = Interface::new(
                IfaceConfig::new(HardwareAddress::Ip),
                &mut device,
                SmolInstant::from_millis(0),
            );
            let smol_ip = to_smol_ip(local_ip);
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(smol_ip, prefix_len));
            });
            match local_ip {
                IpAddr::V4(v4) => {
                    let _ = iface.routes_mut().add_default_ipv4_route(v4);
                }
                IpAddr::V6(v6) => {
                    let _ = iface.routes_mut().add_default_ipv6_route(v6);
                }
            }

            let mut sockets = SocketSet::new(vec![]);
            let mut active: HashMap<SocketHandle, ActiveSocket> = HashMap::new();
            let mut next_port: u16 = EPHEMERAL_START;
            let start = Instant::now();
            let mut scratch = vec![0u8; TCP_RX_BUF];

            loop {
                let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
                iface.poll(now, &mut device, &mut sockets);

                while let Some(pkt) = device.tx_queue.pop_front() {
                    if tun_tx.send(pkt).await.is_err() {
                        return;
                    }
                }

                let mut to_remove = Vec::new();
                // Poll again immediately only if sockets moved data or changed state.
                let mut moved = false;
                for (&handle, entry) in active.iter_mut() {
                    let sock = sockets.get_mut::<tcp::Socket>(handle);

                    if let Some(tx) = entry.connect_tx.take() {
                        match sock.state() {
                            tcp::State::Established | tcp::State::CloseWait => {
                                let _ = tx.send(Ok(()));
                            }
                            tcp::State::Closed => {
                                let _ = tx.send(Err(anyhow::anyhow!("VPN TCP connection refused or timed out")));
                                to_remove.push(handle);
                                continue;
                            }
                            _ => {
                                entry.connect_tx = Some(tx);
                            }
                        }
                    }

                    let mut shared = entry.shared.lock().unwrap_or_else(|e| e.into_inner());
                    if shared.dropped {
                        sock.abort();
                        to_remove.push(handle);
                        continue;
                    }

                    if sock.can_send() && !shared.tx.is_empty() {
                        let (first, second) = shared.tx.as_slices();
                        let sent = sock.send_slice(first).unwrap_or(0);
                        let mut total_sent = sent;
                        if sent == first.len() && !second.is_empty() {
                            total_sent += sock.send_slice(second).unwrap_or(0);
                        }
                        if total_sent > 0 {
                            moved = true;
                            shared.tx.drain(..total_sent);
                            if let Some(w) = shared.write_waker.take() {
                                w.wake();
                            }
                        }
                    }

                    if shared.write_closed && shared.tx.is_empty() && sock.may_send() {
                        moved = true;
                        sock.close();
                    }

                    if sock.can_recv() {
                        let avail = TCP_RX_BUF.saturating_sub(shared.rx.len());
                        if avail > 0 {
                            let to_read = avail.min(scratch.len());
                            if let Ok(n) = sock.recv_slice(&mut scratch[..to_read])
                                && n > 0
                            {
                                shared.rx.extend(&scratch[..n]);
                                if let Some(w) = shared.read_waker.take() {
                                    w.wake();
                                }
                            }
                        }
                    }

                    match sock.state() {
                        tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck | tcp::State::TimeWait => {
                            if !shared.peer_closed {
                                shared.peer_closed = true;
                                if let Some(w) = shared.read_waker.take() {
                                    w.wake();
                                }
                            }
                        }
                        tcp::State::Closed => {
                            if !shared.peer_closed {
                                shared.peer_closed = true;
                                if let Some(w) = shared.read_waker.take() {
                                    w.wake();
                                }
                            }
                            if let Some(w) = shared.write_waker.take() {
                                w.wake();
                            }
                            to_remove.push(handle);
                        }
                        _ => {}
                    }
                }

                for handle in to_remove {
                    active.remove(&handle);
                    sockets.remove(handle);
                }

                let now_after = if moved {
                    let t = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
                    iface.poll(t, &mut device, &mut sockets);
                    while let Some(pkt) = device.tx_queue.pop_front() {
                        if tun_tx.send(pkt).await.is_err() {
                            return;
                        }
                    }
                    t
                } else {
                    now
                };

                let delay = iface
                    .poll_delay(now_after, &sockets)
                    .map(|d| Duration::from_millis(d.total_millis().max(1)))
                    .unwrap_or_else(|| Duration::from_millis(250));

                tokio::select! {
                    pkt = tun_rx.recv() => {
                        match pkt {
                            Some(p) => {
                                device.rx_queue.push_back(p);
                                // Batch up to 64 ready IP packets before polling smoltcp.
                                while device.rx_queue.len() < 64 {
                                    match tun_rx.try_recv() {
                                        Ok(next) => device.rx_queue.push_back(next),
                                        Err(_) => break,
                                    }
                                }
                            }
                            None => return,
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(NetCmd::Connect { target, reply }) => {
                                let port = alloc_port(&mut next_port, &active);
                                let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]);
                                let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]);
                                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                                sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                                let remote = (to_smol_ip(target.ip()), target.port());
                                if let Err(err) = sock.connect(iface.context(), remote, port) {
                                    let _ = reply.send(Err(anyhow::anyhow!("VPN TCP connect failed: {err:?}")));
                                    continue;
                                }
                                let handle = sockets.add(sock);
                                let shared = Arc::new(Mutex::new(StreamShared::new()));
                                let (conn_tx, conn_rx) = oneshot::channel();
                                active.insert(
                                    handle,
                                    ActiveSocket {
                                        port,
                                        shared: Arc::clone(&shared),
                                        connect_tx: Some(conn_tx),
                                    },
                                );
                                let stream = NetTcpStream {
                                    shared,
                                    notify: Arc::clone(&reactor_notify),
                                };
                                tokio::spawn(async move {
                                    match conn_rx.await {
                                        Ok(Ok(())) => {
                                            let _ = reply.send(Ok(stream));
                                        }
                                        Ok(Err(err)) => {
                                            let _ = reply.send(Err(err));
                                        }
                                        Err(_) => {
                                            let _ = reply.send(Err(anyhow::anyhow!("VPN connect aborted")));
                                        }
                                    }
                                });
                            }
                            Some(NetCmd::Shutdown) | None => return,
                        }
                    }
                    _ = reactor_notify.notified() => {}
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        });

        UserspaceNetStackHandle { cmd_tx, local_ip }
    }
}

fn alloc_port(next_port: &mut u16, active: &HashMap<SocketHandle, ActiveSocket>) -> u16 {
    for _ in 0..=(EPHEMERAL_END - EPHEMERAL_START) {
        let port = *next_port;
        *next_port = if port == EPHEMERAL_END {
            EPHEMERAL_START
        } else {
            port + 1
        };
        if !active.values().any(|s| s.port == port) {
            return port;
        }
    }
    *next_port
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

#[allow(dead_code)]
pub fn default_gateway_for(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    }
}
