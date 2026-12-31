use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use app::proxy::auth::{KeyStore, RateConfig, create_key, revoke_key};
use app::proxy::config::{Config, VpnProtocol};
use app::proxy::relay::{Relay, bind};
use app::proxy::vpn::{EgressDialer, VpnStream};
use base64::Engine as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fvr-e2e-{}-{}-{}", std::process::id(), tag, n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_config(tokens: &Path, allow_private: bool) -> Config {
    Config {
        public_listen: "0.0.0.0:0".parse().unwrap(),
        local_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        vpn_protocol: VpnProtocol::OpenVpn,
        vpn_profiles_dir: tokens.parent().unwrap().to_path_buf(),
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
        tokens_file: tokens.to_path_buf(),
        admin_token_file: tokens.with_extension("admin"),
        default_rpm: 60,
        default_max_concurrent: 16,
        max_header_bytes: 65_536,
        connect_timeout_secs: 10,
        tunnel_connect_timeout_secs: 10,
        idle_timeout_secs: 300,
        auto_rotate: false,
        rotate_cooldown_secs: 20,
        allowed_ports: None,
        blocked_ports: vec![],
        allow_private_targets: allow_private,
        public_no_auth: false,
        public_bandwidth_bytes_per_sec: 1_048_576,
        max_concurrent_connections: 128,
    }
}

/// In-process dialer standing in for the native VPN userspace netstack in E2E tests.
struct LoopbackTestDialer;

impl EgressDialer for LoopbackTestDialer {
    fn dial(&self, target: SocketAddr) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        Box::pin(async move {
            let stream = TcpStream::connect(target).await?;
            Ok(Box::new(stream) as VpnStream)
        })
    }

    fn wait_if_rotating(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    fn rotate(&self, _reason: &str, _force: bool) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + '_>> {
        Box::pin(async { Ok(false) })
    }

    fn rotate_manual(
        &self,
        _reason: &str,
        _bypass_cooldown: bool,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + '_>> {
        Box::pin(async { Ok(false) })
    }

    fn dial_region(
        &self,
        _region: &str,
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        self.dial(target)
    }

    fn status(&self) -> Pin<Box<dyn Future<Output = serde_json::Value> + Send + '_>> {
        Box::pin(async { json!({ "healthy": true, "protocol": "test" }) })
    }

    fn cooldown_secs(&self) -> u64 {
        5
    }

    fn auto_rotate_enabled(&self) -> bool {
        false
    }

    fn protocol(&self) -> &'static str {
        "test"
    }
}

/// Raw TCP echo server (uppercases input) for verifying CONNECT tunnels.
async fn spawn_echo_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let upper: Vec<u8> = buf[..n].iter().map(|b| b.to_ascii_uppercase()).collect();
                    if s.write_all(&upper).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// HTTP origin server that echoes the received request line and checks that
/// proxy credentials were stripped.
async fn spawn_http_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                let head_end = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let body = format!(
                    "request_line={}|has_proxy_auth={}",
                    head.lines().next().unwrap_or(""),
                    head.to_ascii_lowercase().contains("proxy-authorization")
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn start_relay(cfg: Config, rpm: Option<u32>) -> (std::net::SocketAddr, String, Arc<Relay>) {
    start_relay_with_dialer(cfg, rpm, Arc::new(LoopbackTestDialer)).await
}

async fn start_relay_with_dialer(
    cfg: Config,
    rpm: Option<u32>,
    dialer: Arc<dyn EgressDialer>,
) -> (std::net::SocketAddr, String, Arc<Relay>) {
    let token = create_key(&cfg.tokens_file, "client", rpm, None).unwrap();
    let keys = KeyStore::load(
        cfg.tokens_file.clone(),
        RateConfig {
            rpm: cfg.default_rpm,
            max_concurrent: cfg.default_max_concurrent,
        },
    )
    .unwrap();
    let relay = Relay::new(cfg, keys, dialer);
    let listener = bind(&"127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let r = Arc::clone(&relay);
    tokio::spawn(async move { r.serve_plain(listener).await });
    (addr, token, relay)
}

async fn send_and_read(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).to_string()
}

#[tokio::test]
async fn connect_requires_auth_and_tunnels_raw_bytes() {
    let echo = spawn_echo_server().await;
    let (relay_addr, token, _relay) = start_relay(test_config(&temp_dir("t1").join("tokens.json"), true), None).await;

    let no_auth = send_and_read(
        relay_addr,
        &format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo.port(),
            echo.port()
        ),
    )
    .await;
    assert!(no_auth.starts_with("HTTP/1.1 407"), "got {no_auth}");
    assert!(no_auth.contains("Proxy-Authenticate: Basic"));

    let mut s = TcpStream::connect(relay_addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {}\r\n\r\n",
        echo.port(),
        echo.port(),
        base64::engine::general_purpose::STANDARD.encode(format!("relay:{token}"))
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = [0u8; 128];
    let n = s.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..n]).to_string();
    assert!(head.starts_with("HTTP/1.1 200 Connection established"), "got {head}");
    s.write_all(b"hello tunnel").await.unwrap();
    let mut reply = [0u8; 64];
    let n = s.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"HELLO TUNNEL");
}

#[tokio::test]
async fn absolute_uri_http_is_rewritten_and_proxy_headers_stripped() {
    let http = spawn_http_server().await;
    let (relay_addr, token, _relay) = start_relay(test_config(&temp_dir("t2").join("tokens.json"), true), None).await;

    let req = format!(
        "GET http://127.0.0.1:{}/hello?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {token}\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n",
        http.port(),
        http.port()
    );
    let resp = send_and_read(relay_addr, &req).await;
    assert!(resp.contains("HTTP/1.1 200 OK"), "got {resp}");
    assert!(resp.contains("request_line=GET /hello?q=1 HTTP/1.1"), "got {resp}");
    assert!(resp.contains("has_proxy_auth=false"), "got {resp}");
    assert!(!resp.contains(&token), "token leaked to origin: {resp}");
}

#[tokio::test]
async fn private_targets_are_blocked_by_default() {
    let echo = spawn_echo_server().await;
    let (relay_addr, token, _relay) = start_relay(test_config(&temp_dir("t3").join("tokens.json"), false), None).await;

    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {token}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    let resp = send_and_read(relay_addr, &req).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "got {resp}");
}

#[tokio::test]
async fn rate_limit_and_hot_revocation() {
    let echo = spawn_echo_server().await;
    let dir = temp_dir("t4");
    let tokens = dir.join("tokens.json");
    let (relay_addr, token, relay) = {
        let cfg = test_config(&tokens, true);
        let token = create_key(&tokens, "client", Some(1), None).unwrap();
        let keys = KeyStore::load(
            tokens.clone(),
            RateConfig {
                rpm: 60,
                max_concurrent: 16,
            },
        )
        .unwrap();
        let relay = Relay::new(cfg, keys, Arc::new(LoopbackTestDialer));
        let listener = bind(&"127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let r = Arc::clone(&relay);
        tokio::spawn(async move { r.serve_plain(listener).await });
        (addr, token, relay)
    };
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {token}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    let first = send_and_read(relay_addr, &req).await;
    assert!(first.is_empty() || first.contains("200"), "got {first}");
    let second = send_and_read(relay_addr, &req).await;
    assert!(second.starts_with("HTTP/1.1 429"), "got {second}");
    assert!(second.contains("Retry-After: 60"), "got {second}");

    revoke_key(&tokens, "client").unwrap();
    relay.keys.maybe_reload().await;
    let third = send_and_read(relay_addr, &req).await;
    assert!(third.starts_with("HTTP/1.1 407"), "got {third}");
}

#[tokio::test]
async fn public_no_auth_works_with_global_bandwidth_limit_and_auth_is_unlimited() {
    let echo = spawn_echo_server().await;
    let mut cfg = test_config(&temp_dir("t5").join("tokens.json"), true);
    cfg.public_no_auth = true;
    // Set a low global bandwidth cap so public traffic can be verified as allowed,
    // while invalid tokens are still rejected with 407.
    cfg.public_bandwidth_bytes_per_sec = 65_536;
    let (relay_addr, token, _relay) = start_relay(cfg, None).await;

    // Invalid token must still be rejected with 407.
    let bad_auth = send_and_read(
        relay_addr,
        &format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer fvr_invalid\r\n\r\n",
            echo.port(),
            echo.port()
        ),
    )
    .await;
    assert!(bad_auth.starts_with("HTTP/1.1 407"), "got {bad_auth}");

    // Missing token succeeds via public mode.
    let mut pub_stream = TcpStream::connect(relay_addr).await.unwrap();
    let pub_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    pub_stream.write_all(pub_req.as_bytes()).await.unwrap();
    let mut head = [0u8; 128];
    let n = pub_stream.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..n]).to_string();
    assert!(head.starts_with("HTTP/1.1 200 Connection established"), "got {head}");
    pub_stream.write_all(b"public ok").await.unwrap();
    let mut reply = [0u8; 64];
    let n = pub_stream.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"PUBLIC OK");

    // Valid token still succeeds (bypasses public bandwidth limiter).
    let mut auth_stream = TcpStream::connect(relay_addr).await.unwrap();
    let auth_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {token}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    auth_stream.write_all(auth_req.as_bytes()).await.unwrap();
    let mut head = [0u8; 128];
    let n = auth_stream.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..n]).to_string();
    assert!(head.starts_with("HTTP/1.1 200 Connection established"), "got {head}");
    auth_stream.write_all(b"auth unlimited").await.unwrap();
    let mut reply = [0u8; 64];
    let n = auth_stream.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"AUTH UNLIMITED");
}

#[tokio::test]
async fn long_lived_tunnel_survives_past_connect_timeout() {
    let echo = spawn_echo_server().await;
    let mut cfg = test_config(&temp_dir("t6").join("tokens.json"), true);
    cfg.connect_timeout_secs = 1;
    cfg.idle_timeout_secs = 5;
    let (relay_addr, token, _relay) = start_relay(cfg, None).await;

    let mut s = TcpStream::connect(relay_addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {token}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = [0u8; 128];
    let n = s.read(&mut head).await.unwrap();
    assert!(
        String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200 Connection established"),
        "expected 200 established"
    );

    s.write_all(b"first").await.unwrap();
    let mut reply = [0u8; 64];
    let n = s.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"FIRST");

    // Sleep past connect_timeout_secs (1s) to verify active tunnels are not killed.
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;

    s.write_all(b"second").await.unwrap();
    let n = s.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"SECOND");
}

#[tokio::test]
async fn idle_tunnel_closes_after_idle_timeout() {
    let echo = spawn_echo_server().await;
    let mut cfg = test_config(&temp_dir("t7").join("tokens.json"), true);
    cfg.idle_timeout_secs = 1;
    let (relay_addr, token, relay) = start_relay(cfg, None).await;

    let mut s = TcpStream::connect(relay_addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {token}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = [0u8; 128];
    let n = s.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200 Connection established"));

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), s.read(&mut buf))
        .await
        .expect("idle tunnel should close promptly")
        .unwrap_or(0);
    assert_eq!(n, 0, "expected EOF after idle timeout");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(relay.metrics.active.load(Ordering::Relaxed), 0);
}

struct FailingTestDialer;

impl EgressDialer for FailingTestDialer {
    fn dial(&self, _target: SocketAddr) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        Box::pin(async { Err(anyhow::anyhow!("VPN tunnel is not connected")) })
    }

    fn wait_if_rotating(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    fn rotate(&self, _reason: &str, _force: bool) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + '_>> {
        Box::pin(async { Ok(false) })
    }

    fn rotate_manual(
        &self,
        _reason: &str,
        _bypass_cooldown: bool,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + '_>> {
        Box::pin(async { Ok(false) })
    }

    fn dial_region(
        &self,
        _region: &str,
        _target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        Box::pin(async { Err(anyhow::anyhow!("VPN tunnel is not connected")) })
    }

    fn status(&self) -> Pin<Box<dyn Future<Output = serde_json::Value> + Send + '_>> {
        Box::pin(async { json!({ "healthy": false, "protocol": "test" }) })
    }

    fn cooldown_secs(&self) -> u64 {
        5
    }

    fn auto_rotate_enabled(&self) -> bool {
        false
    }

    fn protocol(&self) -> &'static str {
        "test"
    }
}

#[tokio::test]
async fn failing_vpn_dial_returns_502() {
    let echo = spawn_echo_server().await;
    let mut cfg = test_config(&temp_dir("t8").join("tokens.json"), true);
    cfg.tunnel_connect_timeout_secs = 1;
    let (relay_addr, token, _relay) = start_relay_with_dialer(cfg, None, Arc::new(FailingTestDialer)).await;

    let started = std::time::Instant::now();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {token}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    let resp = send_and_read(relay_addr, &req).await;
    let elapsed = started.elapsed();
    assert!(resp.starts_with("HTTP/1.1 502"), "got {resp}");
    assert!(
        elapsed < std::time::Duration::from_secs(8),
        "expected prompt 502 on failing VPN dial, took {elapsed:?}"
    );
}

struct WaitingRotationDialer {
    rot_rx: tokio::sync::watch::Receiver<bool>,
}

impl EgressDialer for WaitingRotationDialer {
    fn dial(&self, target: SocketAddr) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        let ready = *self.rot_rx.borrow();
        Box::pin(async move {
            if !ready {
                return Err(anyhow::anyhow!("still rotating"));
            }
            let stream = TcpStream::connect(target).await?;
            Ok(Box::new(stream) as VpnStream)
        })
    }

    fn wait_if_rotating(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let mut rx = self.rot_rx.clone();
        Box::pin(async move {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        })
    }

    fn rotate(&self, _reason: &str, _force: bool) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + '_>> {
        Box::pin(async { Ok(false) })
    }

    fn rotate_manual(
        &self,
        _reason: &str,
        _bypass_cooldown: bool,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + '_>> {
        Box::pin(async { Ok(false) })
    }

    fn status(&self) -> Pin<Box<dyn Future<Output = serde_json::Value> + Send + '_>> {
        let ready = *self.rot_rx.borrow();
        Box::pin(async move { json!({ "healthy": ready, "rotating": !ready, "protocol": "test" }) })
    }

    fn cooldown_secs(&self) -> u64 {
        5
    }

    fn auto_rotate_enabled(&self) -> bool {
        false
    }

    fn protocol(&self) -> &'static str {
        "test"
    }
}

#[tokio::test]
async fn proxy_request_waits_while_rotation_in_flight() {
    let echo = spawn_echo_server().await;
    let (rot_tx, rot_rx) = tokio::sync::watch::channel(false);
    let dialer = Arc::new(WaitingRotationDialer { rot_rx });
    let (relay_addr, token, _relay) =
        start_relay_with_dialer(test_config(&temp_dir("t9").join("tokens.json"), true), None, dialer).await;

    let started = std::time::Instant::now();
    let complete_task = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let _ = rot_tx.send(true);
    });

    let mut s = TcpStream::connect(relay_addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {token}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = [0u8; 128];
    let n = s.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..n]).to_string();
    assert!(head.starts_with("HTTP/1.1 200 Connection established"), "got {head}");
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(60),
        "expected request to wait for rotation, elapsed {:?}",
        started.elapsed()
    );
    s.write_all(b"after rotate").await.unwrap();
    let mut reply = [0u8; 64];
    let n = s.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"AFTER ROTATE");
    complete_task.await.unwrap();
}
