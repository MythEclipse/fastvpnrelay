//! Integration tests for `POST /api/region` — per-request region-specific egress.
//!
//! Verifies that `/api/region` proxies one HTTP request through a
//! region-specific tunnel, never mutates the globally active tunnel,
//! validates input, and enforces the same auth/rate-limit model as
//! `POST /api/rotate`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use app::models::RelayKey;
use app::proxy::auth::{KeyStore, RateConfig, generate_token, hash_token};
use app::proxy::config::{Config, VpnProtocol};
use app::proxy::db_sync;
use app::proxy::vpn::{EgressDialer, VpnStream};
use laravel::model::create;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream};

static DIALER: OnceLock<Arc<RegionTestDialer>> = OnceLock::new();

/// In-process fake dialer standing in for the native VPN netstack. Records
/// which path was used so tests can assert `dial_region` was called and the
/// global `dial` was not.
struct RegionTestDialer {
    dialed_regions: Arc<Mutex<Vec<String>>>,
    waited_regions: Arc<Mutex<Vec<String>>>,
    global_dials: Arc<Mutex<u32>>,
}

impl RegionTestDialer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            dialed_regions: Arc::new(Mutex::new(Vec::new())),
            waited_regions: Arc::new(Mutex::new(Vec::new())),
            global_dials: Arc::new(Mutex::new(0)),
        })
    }

    fn dialed_regions(&self) -> Vec<String> {
        self.dialed_regions.lock().unwrap().clone()
    }

    fn waited_regions(&self) -> Vec<String> {
        self.waited_regions.lock().unwrap().clone()
    }

    fn global_dials(&self) -> u32 {
        *self.global_dials.lock().unwrap()
    }
}

impl EgressDialer for RegionTestDialer {
    fn dial(&self, _target: SocketAddr) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        let counter = self.global_dials.clone();
        Box::pin(async move {
            *counter.lock().unwrap() += 1;
            Err(anyhow::anyhow!("global dial must not be used by /api/region"))
        })
    }

    fn dial_region(
        &self,
        region: &str,
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<VpnStream>> + Send + '_>> {
        let regions = self.dialed_regions.clone();
        let region = region.to_owned();
        Box::pin(async move {
            regions.lock().unwrap().push(region.clone());
            if region != "SG" {
                return Err(anyhow::anyhow!("no VPN profiles available for region {region}"));
            }
            TcpStream::connect(target)
                .await
                .map(|s| Box::new(s) as VpnStream)
                .map_err(|e| anyhow::anyhow!("dial_region {region} failed: {e}"))
        })
    }

    fn wait_if_rotating(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    fn wait_if_region_rotating(&self, region: &str) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let waited = self.waited_regions.clone();
        let region = region.to_owned();
        Box::pin(async move {
            waited.lock().unwrap().push(region);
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

/// Echo server that reads one HTTP request and returns a canned 200 response.
async fn spawn_echo() -> SocketAddr {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nHello, World!";
        let _ = stream.write_all(response).await;
        let _ = stream.shutdown().await;
    });
    addr
}

fn test_config(profiles_dir: PathBuf, tokens: &std::path::Path, allow_private: bool) -> Config {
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
        tokens_file: tokens.to_path_buf(),
        admin_token_file: tokens.with_extension("admin"),
        default_rpm: 60,
        default_max_concurrent: 16,
        max_header_bytes: 65_536,
        connect_timeout_secs: 10,
        tunnel_connect_timeout_secs: 2,
        idle_timeout_secs: 300,
        auto_rotate: false,
        rotate_cooldown_secs: 20,
        allowed_ports: None,
        blocked_ports: vec![22, 23, 25],
        allow_private_targets: allow_private,
        public_no_auth: true,
        public_bandwidth_bytes_per_sec: 1_048_576,
        max_concurrent_connections: 128,
    }
}

fn init_globals() -> Arc<RegionTestDialer> {
    DIALER
        .get_or_init(|| {
            let dialer = RegionTestDialer::new();
            let dir = std::env::temp_dir().join(format!(
                "fvr-region-{}-{}",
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
            let profiles = dir.join("profiles");
            std::fs::create_dir_all(&profiles).unwrap();
            // A profile for region SG so `profiles_for_region("SG")` succeeds.
            std::fs::write(
                profiles.join("NCVPN-SG-Singapore.conf"),
                "[Interface]\nPrivateKey=test\n",
            )
            .unwrap();
            let cfg = Arc::new(test_config(profiles, &tokens, true));
            let keystore = KeyStore::load(
                tokens,
                RateConfig {
                    rpm: 60,
                    max_concurrent: 16,
                },
            )
            .unwrap();
            db_sync::init(cfg, keystore, dialer.clone());
            dialer
        })
        .clone()
}

fn dialer() -> Arc<RegionTestDialer> {
    DIALER.get().cloned().expect("globals initialized by init_globals")
}

/// Create a valid enabled API key and return its bearer token, so a test
/// bypasses the shared public rate limiter.
async fn auth_header() -> laravel::Result<String> {
    let token = generate_token();
    create!(RelayKey {
        name: format!("region-test-{}", std::process::id()),
        token_hash: hash_token(&token),
        enabled: true,
        rpm: 60,
        max_concurrent: 16,
    })
    .await?;
    Ok(format!("Bearer {token}"))
}

#[laravel::test]
async fn region_endpoint_proxies_through_region_tunnel(app: Application) -> laravel::Result<()> {
    init_globals();
    let echo_addr = spawn_echo().await;
    let auth = auth_header().await?;

    let res = app
        .post("/api/region")
        .header("authorization", &auth)
        .json(json!({
            "region": "SG",
            "target": "127.0.0.1",
            "port": echo_addr.port(),
            "method": "GET",
            "path": "/hello",
        }))
        .await;

    assert_eq!(res.status(), 200);
    let body: Value = res.json();
    assert_eq!(body["ok"], true);
    assert_eq!(body["region"], "SG");
    assert_eq!(body["target"], "127.0.0.1");
    assert_eq!(body["port"], echo_addr.port());
    assert_eq!(body["method"], "GET");
    assert_eq!(body["path"], "/hello");
    assert_eq!(body["status"], 200);
    assert_eq!(body["body"], "Hello, World!");

    // Region dialer was used; the global dial path was not.
    assert!(dialer().dialed_regions().iter().any(|r| r == "SG"));
    assert_eq!(dialer().global_dials(), 0);
    Ok(())
}

#[laravel::test]
async fn region_endpoint_invalid_region_returns_400(app: Application) -> laravel::Result<()> {
    init_globals();
    let echo_addr = spawn_echo().await;
    let auth = auth_header().await?;

    let res = app
        .post("/api/region")
        .header("authorization", &auth)
        .json(json!({
            "region": "not-a-region",
            "target": "127.0.0.1",
            "port": echo_addr.port(),
        }))
        .await;

    assert_eq!(res.status(), 400);
    let body: Value = res.json();
    assert_eq!(body["ok"], false);
    assert!(body["error"].as_str().unwrap().contains("2-letter code"));
    Ok(())
}

#[laravel::test]
async fn region_endpoint_unknown_region_returns_502(app: Application) -> laravel::Result<()> {
    init_globals();
    let echo_addr = spawn_echo().await;
    let auth = auth_header().await?;

    let res = app
        .post("/api/region")
        .header("authorization", &auth)
        .json(json!({
            "region": "XX",
            "target": "127.0.0.1",
            "port": echo_addr.port(),
        }))
        .await;

    assert_eq!(res.status(), 502);
    let body: Value = res.json();
    assert_eq!(body["ok"], false);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("no VPN profiles available for region XX")
    );
    Ok(())
}

#[laravel::test]
async fn region_endpoint_blocked_port_returns_403(app: Application) -> laravel::Result<()> {
    init_globals();
    let auth = auth_header().await?;

    // Port 22 is in the default blocked_ports list.
    let res = app
        .post("/api/region")
        .header("authorization", &auth)
        .json(json!({
            "region": "SG",
            "target": "127.0.0.1",
            "port": 22,
        }))
        .await;

    assert_eq!(res.status(), 403);
    let body: Value = res.json();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "blocked destination");
    Ok(())
}

#[laravel::test]
async fn region_endpoint_empty_body_returns_400(app: Application) -> laravel::Result<()> {
    init_globals();
    let auth = auth_header().await?;

    let res = app
        .post("/api/region")
        .header("authorization", &auth)
        .json(json!({ "region": "SG" }))
        .await;
    assert_eq!(res.status(), 400);
    let body: Value = res.json();
    assert_eq!(body["ok"], false);
    assert!(body["error"].as_str().unwrap().contains("target is required"));
    Ok(())
}

#[laravel::test]
async fn region_endpoint_invalid_json_returns_400(app: Application) -> laravel::Result<()> {
    init_globals();
    let auth = auth_header().await?;

    let res = app
        .post("/api/region")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body("not json")
        .await;
    assert_eq!(res.status(), 400);
    Ok(())
}

#[laravel::test]
async fn region_endpoint_does_not_mutate_global_routing_state(app: Application) -> laravel::Result<()> {
    init_globals();
    let echo_addr = spawn_echo().await;
    let auth = auth_header().await?;

    let res = app
        .post("/api/region")
        .header("authorization", &auth)
        .json(json!({
            "region": "SG",
            "target": "127.0.0.1",
            "port": echo_addr.port(),
        }))
        .await;
    assert_eq!(res.status(), 200);

    // No global dial was invoked by the region request.
    assert_eq!(dialer().global_dials(), 0);

    // Global VPN status reports no active tunnel.
    let status = app.get("/api/vpn").header("authorization", &auth).await;
    let body: Value = status.json();
    assert!(body["watchdog"]["active_tunnel"].is_null());
    assert_eq!(body["protocol"], "test");
    Ok(())
}

#[laravel::test]
async fn region_endpoint_allows_public_without_token(app: Application) -> laravel::Result<()> {
    init_globals();
    let echo_addr = spawn_echo().await;

    // No Authorization header: allowed as public traffic when public_no_auth is on.
    let res = app
        .post("/api/region")
        .json(json!({
            "region": "SG",
            "target": "127.0.0.1",
            "port": echo_addr.port(),
        }))
        .await;

    assert_eq!(res.status(), 200);
    let body: Value = res.json();
    assert_eq!(body["ok"], true);
    assert_eq!(body["region"], "SG");
    assert_eq!(body["body"], "Hello, World!");
    assert!(dialer().dialed_regions().iter().any(|r| r == "SG"));
    assert_eq!(dialer().global_dials(), 0);
    Ok(())
}

#[laravel::test]
async fn region_endpoint_requires_valid_key_when_present(app: Application) -> laravel::Result<()> {
    init_globals();
    let echo_addr = spawn_echo().await;

    let res = app
        .post("/api/region")
        .header("authorization", "Bearer fvr_invalid")
        .json(json!({
            "region": "SG",
            "target": "127.0.0.1",
            "port": echo_addr.port(),
        }))
        .await;

    assert_eq!(res.status(), 401);
    Ok(())
}

#[laravel::test]
async fn region_endpoint_waits_for_region_rotation_before_dialing(app: Application) -> laravel::Result<()> {
    init_globals();
    let echo_addr = spawn_echo().await;
    let auth = auth_header().await?;

    let res = app
        .post("/api/region")
        .header("authorization", &auth)
        .json(json!({
            "region": "SG",
            "target": "127.0.0.1",
            "port": echo_addr.port(),
            "method": "GET",
            "path": "/wait-check",
        }))
        .await;

    assert_eq!(res.status(), 200);
    assert!(dialer().waited_regions().iter().any(|r| r == "SG"));
    Ok(())
}
