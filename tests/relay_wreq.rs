//! End-to-end tests for `ANY /api/relay` (Vercel-compatible `wreq` relay
//! routed strictly through the VPN tunnel with zero header/IP leaks).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use app::proxy::auth::{KeyStore, RateConfig};
use app::proxy::config::{Config, VpnProtocol};
use app::proxy::db_sync;
use app::proxy::vpn::{EgressDialer, VpnStream};
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream};

static DIALER: OnceLock<Arc<RelayTestDialer>> = OnceLock::new();

struct RelayTestDialer {
    global_dials: Mutex<u32>,
    region_dials: Mutex<Vec<String>>,
}

impl RelayTestDialer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            global_dials: Mutex::new(0),
            region_dials: Mutex::new(Vec::new()),
        })
    }

    fn global_dials(&self) -> u32 {
        *self.global_dials.lock().unwrap()
    }

    fn region_dials(&self) -> Vec<String> {
        self.region_dials.lock().unwrap().clone()
    }

    fn reset(&self) {
        *self.global_dials.lock().unwrap() = 0;
        self.region_dials.lock().unwrap().clear();
    }
}

impl EgressDialer for RelayTestDialer {
    fn dial(&self, target: SocketAddr) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        *self.global_dials.lock().unwrap() += 1;
        Box::pin(async move {
            let s = TcpStream::connect(target).await?;
            Ok(Box::new(s) as VpnStream)
        })
    }

    fn dial_region(
        &self,
        region: &str,
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        self.region_dials.lock().unwrap().push(region.to_owned());
        Box::pin(async move {
            let s = TcpStream::connect(target).await?;
            Ok(Box::new(s) as VpnStream)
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

    fn status(&self) -> Pin<Box<dyn Future<Output = Value> + Send + '_>> {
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

fn init_globals() -> Arc<RelayTestDialer> {
    DIALER
        .get_or_init(|| {
            let dialer = RelayTestDialer::new();
            let dir = std::env::temp_dir().join(format!(
                "fvr-relay-wreq-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let tokens = dir.join("tokens.json");
            std::fs::write(&tokens, r#"{"keys":[]}"#).unwrap();

            let cfg = Arc::new(Config {
                public_listen: "0.0.0.0:0".parse().unwrap(),
                local_listen: "127.0.0.1:0".parse().unwrap(),
                admin_listen: "127.0.0.1:0".parse().unwrap(),
                vpn_protocol: VpnProtocol::WireGuard,
                vpn_profiles_dir: dir.clone(),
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
                relay_secret: Some("test-relay-secret".to_owned()),
                tls_cert: PathBuf::from("/nonexistent.crt"),
                tls_key: PathBuf::from("/nonexistent.key"),
                tokens_file: tokens.clone(),
                admin_token_file: dir.join("admin.token"),
                default_rpm: 60,
                default_max_concurrent: 16,
                max_header_bytes: 65_536,
                connect_timeout_secs: 10,
                tunnel_connect_timeout_secs: 5,
                idle_timeout_secs: 30,
                auto_rotate: false,
                rotate_cooldown_secs: 20,
                allowed_ports: None,
                blocked_ports: vec![22, 23, 25],
                allow_private_targets: true,
                public_no_auth: false,
                public_bandwidth_bytes_per_sec: 1_048_576,
                max_concurrent_connections: 128,
            });
            let keys = KeyStore::load(
                tokens,
                RateConfig {
                    rpm: 60,
                    max_concurrent: 16,
                },
            )
            .unwrap();
            db_sync::init(cfg, keys, dialer.clone());
            dialer
        })
        .clone()
}

async fn spawn_echo_server() -> SocketAddr {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let mut headers = BTreeMap::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_owned();
                        if key == "content-length" {
                            content_len = val.parse().unwrap_or(0);
                        }
                        headers.insert(key, val);
                    }
                }
                let mut body = buf[head_end..].to_vec();
                while body.len() < content_len {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                let payload = json!({
                    "method": method,
                    "path": path,
                    "headers": headers,
                    "body": String::from_utf8_lossy(&body),
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[laravel::test]
async fn wreq_relay_strips_leak_headers_and_routes_strictly_through_vpn(app: Application) {
    let dialer = init_globals();
    dialer.reset();
    let echo = spawn_echo_server().await;

    // Missing secret -> 401
    let unauth = app
        .post("/api/relay")
        .header("x-relay-target", format!("http://127.0.0.1:{}", echo.port()))
        .await;
    assert_eq!(unauth.status(), 401);

    // Missing target -> 400
    let missing_target = app
        .post("/api/relay")
        .header("x-relay-secret", "test-relay-secret")
        .await;
    assert_eq!(missing_target.status(), 400);

    // Blocked port -> 403
    let blocked = app
        .post("/api/relay")
        .header("x-relay-secret", "test-relay-secret")
        .header("x-relay-target", "http://127.0.0.1:22")
        .await;
    assert_eq!(blocked.status(), 403);

    // Valid global relay request with planted leak headers
    let res = app
        .post("/api/relay")
        .header("x-relay-secret", "test-relay-secret")
        .header("x-relay-target", format!("http://127.0.0.1:{}", echo.port()))
        .header("x-relay-path", "/v1/chat/completions")
        .header("authorization", "Bearer upstream-secret")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "9.9.9.9")
        .header("forwarded", "for=9.9.9.9")
        .header("via", "1.1 proxy")
        .header("x-real-ip", "9.9.9.9")
        .header("cf-connecting-ip", "9.9.9.9")
        .header("x-vercel-id", "iad1::123")
        .body(r#"{"ping":"pong"}"#)
        .await;

    assert_eq!(res.status(), 200);
    let data: Value = res.json();
    assert_eq!(data["method"], "POST");
    assert_eq!(data["path"], "/v1/chat/completions");
    assert_eq!(data["body"], r#"{"ping":"pong"}"#);
    assert_eq!(data["headers"]["authorization"], "Bearer upstream-secret");

    let recv_headers = data["headers"].as_object().expect("headers object");
    for forbidden in [
        "x-forwarded-for",
        "forwarded",
        "via",
        "x-real-ip",
        "cf-connecting-ip",
        "x-vercel-id",
        "x-relay-target",
        "x-relay-path",
        "x-relay-secret",
    ] {
        assert!(
            !recv_headers.contains_key(forbidden),
            "leaked header {forbidden}: {recv_headers:?}"
        );
    }
    assert!(dialer.global_dials() >= 1, "must dial through EgressDialer");

    // Per-request region header routes through dial_region without touching global dials
    dialer.reset();
    let region_res = app
        .post("/api/relay")
        .header("x-relay-secret", "test-relay-secret")
        .header("x-relay-target", format!("http://127.0.0.1:{}", echo.port()))
        .header("x-relay-path", "/region-check")
        .header("x-vpn-region", "SG")
        .await;
    assert_eq!(region_res.status(), 200);
    assert_eq!(dialer.region_dials(), vec!["SG".to_owned()]);
    assert_eq!(dialer.global_dials(), 0);
}
