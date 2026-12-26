//! Public HTTP proxy listener, TLS hot-reload, and full-duplex stream relay.

use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde_json::json;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::proxy::auth::{AuthError, KeyStore, extract_token};
use crate::proxy::config::Config;
use crate::proxy::db_sync::{self, UsageRecord};
use crate::proxy::policy::{PolicyError, Target, ip_authority};
use crate::proxy::rotation::Rotator;

const COPY_BUF: usize = 65_536;

#[derive(Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub allowed: AtomicU64,
    pub denied_auth: AtomicU64,
    pub denied_rate: AtomicU64,
    pub denied_policy: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub active: AtomicU64,
}

impl Metrics {
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
    pub fn add_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
    }
    pub fn add_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
    }
    pub fn snapshot(&self) -> serde_json::Value {
        json!({
            "requests": self.requests.load(Ordering::Relaxed),
            "allowed": self.allowed.load(Ordering::Relaxed),
            "denied_auth": self.denied_auth.load(Ordering::Relaxed),
            "denied_rate": self.denied_rate.load(Ordering::Relaxed),
            "denied_policy": self.denied_policy.load(Ordering::Relaxed),
            "upstream_errors": self.upstream_errors.load(Ordering::Relaxed),
            "bytes_in": self.bytes_in.load(Ordering::Relaxed),
            "bytes_out": self.bytes_out.load(Ordering::Relaxed),
            "active": self.active.load(Ordering::Relaxed),
        })
    }
}

/// Hot-reloadable rustls server configuration. Certificates are managed by
/// Caddy; checking mtimes on each accept picks up renewals without a restart.
pub struct TlsState {
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    config: RwLock<Option<Arc<rustls::ServerConfig>>>,
    mtimes: Mutex<Option<(SystemTime, SystemTime)>>,
}

impl TlsState {
    pub fn new(cert_path: std::path::PathBuf, key_path: std::path::PathBuf) -> Arc<Self> {
        Arc::new(Self {
            cert_path,
            key_path,
            config: RwLock::new(None),
            mtimes: Mutex::new(None),
        })
    }

    pub async fn current(&self) -> Result<Option<Arc<rustls::ServerConfig>>> {
        let cert_mtime = std::fs::metadata(&self.cert_path).and_then(|m| m.modified()).ok();
        let key_mtime = std::fs::metadata(&self.key_path).and_then(|m| m.modified()).ok();
        let mut last = self.mtimes.lock().await;
        if let (Some(c), Some(k)) = (cert_mtime, key_mtime) {
            if *last == Some((c, k)) {
                return Ok(self.config.read().await.clone());
            }
            let loaded = load_server_config(&self.cert_path, &self.key_path)?;
            tracing::info!("loaded/reloaded TLS certificate");
            *self.config.write().await = Some(Arc::clone(&loaded));
            *last = Some((c, k));
            return Ok(Some(loaded));
        }
        // Missing files: keep serving the previous config if we had one.
        Ok(self.config.read().await.clone())
    }
}

#[allow(deprecated)]
fn load_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<rustls::ServerConfig>> {
    let certs = {
        let mut f = BufReader::new(
            std::fs::File::open(cert_path).with_context(|| format!("opening cert {}", cert_path.display()))?,
        );
        rustls_pemfile::certs(&mut f)
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("parsing certificate PEM")?
    };
    if certs.is_empty() {
        bail!("no certificates found in {}", cert_path.display());
    }
    let key = {
        let mut f = BufReader::new(
            std::fs::File::open(key_path).with_context(|| format!("opening key {}", key_path.display()))?,
        );
        rustls_pemfile::private_key(&mut f)
            .context("parsing private key PEM")?
            .context("no private key found in key PEM")?
    };
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building rustls server config")?;
    Ok(Arc::new(cfg))
}

/// Global token-bucket bandwidth limiter shared across unauthenticated public clients.
pub struct BandwidthLimiter {
    rate_bps: f64,
    capacity: f64,
    state: Mutex<(f64, std::time::Instant)>,
}

impl BandwidthLimiter {
    pub fn new(bytes_per_sec: u64) -> Self {
        let rate = bytes_per_sec.max(1) as f64;
        let capacity = rate.max(COPY_BUF as f64);
        Self {
            rate_bps: rate,
            capacity,
            state: Mutex::new((capacity, std::time::Instant::now())),
        }
    }

    pub async fn acquire(&self, mut bytes: usize) {
        while bytes > 0 {
            let chunk = (bytes as f64).min(self.capacity);
            let wait = {
                let mut state = self.state.lock().await;
                let now = std::time::Instant::now();
                let elapsed = now.duration_since(state.1).as_secs_f64();
                state.1 = now;
                state.0 = (state.0 + elapsed * self.rate_bps).min(self.capacity);
                if state.0 >= chunk {
                    state.0 -= chunk;
                    bytes = bytes.saturating_sub(chunk as usize);
                    None
                } else {
                    let deficit = chunk - state.0;
                    Some(Duration::from_secs_f64((deficit / self.rate_bps).max(0.001)))
                }
            };
            if let Some(d) = wait {
                tokio::time::sleep(d).await;
            }
        }
    }
}

enum ClientAuth {
    Authenticated(crate::proxy::auth::Authorized),
    Public {
        _global_permit: tokio::sync::OwnedSemaphorePermit,
    },
}

impl ClientAuth {
    fn key_name(&self) -> &str {
        match self {
            Self::Authenticated(a) => &a.name,
            Self::Public { .. } => "public",
        }
    }

    fn is_public(&self) -> bool {
        matches!(self, Self::Public { .. })
    }
}

pub struct Relay {
    pub cfg: Arc<Config>,
    pub keys: Arc<KeyStore>,
    pub rotator: Arc<Rotator>,
    pub metrics: Arc<Metrics>,
    global: Arc<Semaphore>,
    public_limiter: Arc<BandwidthLimiter>,
    tls: Arc<TlsState>,
}

impl Relay {
    pub fn new(cfg: Config, keys: Arc<KeyStore>, rotator: Arc<Rotator>) -> Arc<Self> {
        let tls = TlsState::new(cfg.tls_cert.clone(), cfg.tls_key.clone());
        let public_limiter = Arc::new(BandwidthLimiter::new(cfg.public_bandwidth_bytes_per_sec));
        Arc::new(Self {
            global: Arc::new(Semaphore::new(cfg.max_concurrent_connections.max(1))),
            public_limiter,
            cfg: Arc::new(cfg),
            keys,
            rotator,
            metrics: Arc::new(Metrics::default()),
            tls,
        })
    }

    pub async fn tls_config(&self) -> Result<Option<Arc<rustls::ServerConfig>>> {
        self.tls.current().await
    }

    pub async fn run(self: &Arc<Self>) -> Result<()> {
        // Hot-reload the token file periodically so revocations take effect
        // without restarting the process.
        let keys = Arc::clone(&self.keys);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(15));
            tick.tick().await;
            loop {
                tick.tick().await;
                keys.maybe_reload().await;
            }
        });

        if self.cfg.public_listen.port() != 0 {
            let listener = bind(&self.cfg.public_listen).await?;
            tracing::info!(addr = %self.cfg.public_listen, "public HTTPS proxy listening");
            let relay = Arc::clone(self);
            tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, peer)) => {
                            configure_stream(&stream);
                            let Some(cfg) = relay.tls.current().await.ok().flatten() else {
                                tracing::warn!(%peer, "TLS config unavailable; refusing connection");
                                let mut stream = stream;
                                let _ = stream.shutdown().await;
                                continue;
                            };
                            let acceptor = TlsAcceptor::from(cfg);
                            let relay = Arc::clone(&relay);
                            tokio::spawn(async move {
                                match tokio::time::timeout(Duration::from_secs(15), acceptor.accept(stream)).await {
                                    Ok(Ok(tls_stream)) => {
                                        relay.handle(tls_stream, peer, true).await;
                                    }
                                    Ok(Err(err)) => {
                                        tracing::debug!(%peer, error = %err, "TLS handshake failed");
                                    }
                                    Err(_) => {
                                        tracing::debug!(%peer, "TLS handshake timeout");
                                    }
                                }
                            });
                        }
                        Err(err) => tracing::warn!(error = %err, "public accept failed"),
                    }
                }
            });
        }

        if self.cfg.local_listen.port() != 0 {
            let listener = bind(&self.cfg.local_listen).await?;
            tracing::info!(addr = %self.cfg.local_listen, "local HTTP proxy listening");
            let relay = Arc::clone(self);
            tokio::spawn(async move { relay.serve_plain(listener).await });
        }

        if self.cfg.admin_listen.port() != 0 {
            let listener = bind(&self.cfg.admin_listen).await?;
            tracing::info!(addr = %self.cfg.admin_listen, "admin listener");
            let relay = Arc::clone(self);
            tokio::spawn(async move { crate::proxy::admin::serve(listener, relay).await });
        }
        // Keep the service alive in production; listeners run in background tasks.
        std::future::pending::<Result<()>>().await
    }

    pub async fn serve_plain(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    configure_stream(&stream);
                    let relay = Arc::clone(&self);
                    tokio::spawn(async move { relay.handle(stream, peer, false).await });
                }
                Err(err) => tracing::warn!(error = %err, "plain accept failed"),
            }
        }
    }

    async fn handle<S>(self: Arc<Self>, mut client: S, peer: SocketAddr, is_tls: bool)
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
    {
        Metrics::inc(&self.metrics.requests);
        self.metrics.active.fetch_add(1, Ordering::Relaxed);
        let _active_guard = ActiveGuard(Arc::clone(&self.metrics));

        match self.handle_inner(&mut client, peer, is_tls, None).await {
            Ok(()) => {}
            Err(err) => tracing::debug!(%peer, error = %err, "proxy request ended"),
        }
    }

    /// Handle a proxy request whose HTTP head was already read by the caller
    /// (used to dispatch between proxy traffic and the Halogen/Laravel app on
    /// the same TLS port).
    pub async fn handle_pre<S>(
        self: Arc<Self>,
        client: &mut S,
        peer: SocketAddr,
        is_tls: bool,
        head: (Vec<u8>, usize),
    ) -> Result<()>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin + Send,
    {
        Metrics::inc(&self.metrics.requests);
        self.metrics.active.fetch_add(1, Ordering::Relaxed);
        let _active_guard = ActiveGuard(Arc::clone(&self.metrics));

        let _ = self.handle_inner(client, peer, is_tls, Some(head)).await;
        Ok(())
    }

    async fn handle_inner<S>(
        &self,
        client: &mut S,
        peer: SocketAddr,
        _is_tls: bool,
        pre_read: Option<(Vec<u8>, usize)>,
    ) -> Result<()>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin + Send,
    {
        let (bytes, head_end) = match pre_read {
            Some(head) => head,
            None => match tokio::time::timeout(
                Duration::from_secs(self.cfg.connect_timeout_secs),
                read_head(client, self.cfg.max_header_bytes),
            )
            .await
            {
                Ok(Ok(h)) => h,
                Ok(Err(err)) => {
                    tracing::debug!(%peer, error = %err, "bad request head");
                    let _ = write_simple(client, 400, "Bad Request").await;
                    return Ok(());
                }
                Err(_) => {
                    tracing::debug!(%peer, "request header read timeout");
                    return Ok(());
                }
            },
        };
        let mut headers = [httparse::EMPTY_HEADER; 96];
        let mut req = httparse::Request::new(&mut headers);
        let parsed = req
            .parse(&bytes[..head_end])
            .map_err(|e| anyhow::anyhow!("invalid HTTP request: {e:?}"))?;
        if !parsed.is_complete() {
            let _ = write_simple(client, 400, "Bad Request").await;
            return Ok(());
        }
        let method = req.method.unwrap_or("").to_string();
        let path = req.path.unwrap_or("").to_string();
        let is_connect = method.eq_ignore_ascii_case("CONNECT");

        // Authenticate before any DNS resolution or upstream dial.
        // Missing token is allowed as globally bandwidth-limited public traffic
        // when `public_no_auth` is enabled; invalid tokens are always rejected.
        let auth = match extract_token(req.headers) {
            Some(token) => match self.keys.authorize(&token, Arc::clone(&self.global)).await {
                Ok(a) => ClientAuth::Authenticated(a),
                Err(AuthError::Unauthorized) => {
                    Metrics::inc(&self.metrics.denied_auth);
                    tracing::info!(%peer, "rejected invalid API key");
                    let _ = write_407(client).await;
                    return Ok(());
                }
                Err(AuthError::RateLimited { retry_after_secs }) => {
                    Metrics::inc(&self.metrics.denied_rate);
                    tracing::info!(%peer, key = %auth_key_label(&token), "rate limited API key");
                    let _ = write_simple_with_retry(client, 429, "Too Many Requests", retry_after_secs).await;
                    return Ok(());
                }
            },
            None if self.cfg.public_no_auth => match Arc::clone(&self.global).try_acquire_owned() {
                Ok(permit) => ClientAuth::Public { _global_permit: permit },
                Err(_) => {
                    Metrics::inc(&self.metrics.denied_rate);
                    let _ = write_simple_with_retry(client, 429, "Too Many Requests", 5).await;
                    return Ok(());
                }
            },
            None => {
                Metrics::inc(&self.metrics.denied_auth);
                let _ = write_407(client).await;
                return Ok(());
            }
        };

        let target = match Target::parse(&path, is_connect) {
            Ok(t) => t,
            Err(err) => {
                Metrics::inc(&self.metrics.denied_policy);
                tracing::debug!(%peer, error = %err, "invalid target");
                self.log_usage(
                    &auth,
                    &method,
                    &Target {
                        host: path.clone(),
                        port: 0,
                    },
                    Some("invalid_target"),
                    0,
                    0,
                )
                .await;
                let _ = write_simple(client, 403, "Forbidden").await;
                return Ok(());
            }
        };
        let ips = match self.cfg.resolve_targets(&target).await {
            Ok(ips) => ips,
            Err(PolicyError::BlockedPort) | Err(PolicyError::BlockedAddress) => {
                Metrics::inc(&self.metrics.denied_policy);
                tracing::info!(%peer, key = %auth.key_name(), host = %target.host, port = target.port, "blocked destination");
                self.log_usage(&auth, &method, &target, Some("blocked_destination"), 0, 0)
                    .await;
                let _ = write_simple(client, 403, "Forbidden").await;
                return Ok(());
            }
            Err(PolicyError::ResolveFailed) => {
                Metrics::inc(&self.metrics.denied_policy);
                self.log_usage(&auth, &method, &target, Some("resolve_failed"), 0, 0)
                    .await;
                let _ = write_simple(client, 502, "Bad Gateway").await;
                return Ok(());
            }
        };

        // Wait briefly if a VPN exit rotation is currently in flight so new
        // tunnels land smoothly on the fresh exit IP instead of failing 502.
        self.rotator.wait_if_rotating().await;

        let max_attempts = 3usize;
        let backoffs_ms = [300u64, 1_000u64];
        let mut selected: Option<(TcpStream, Vec<u8>, usize, u16, std::net::IpAddr)> = None;
        let mut last_err: Option<anyhow::Error> = None;

        for attempt in 0..max_attempts {
            let ip = ips[attempt % ips.len()];
            let authority = ip_authority(ip, target.port);
            match self.connect_upstream_tunnel(&authority).await {
                Ok((u, bytes, end, code)) if code == 200 => {
                    selected = Some((u, bytes, end, code, ip));
                    break;
                }
                Ok((u, bytes, end, code)) if (code == 502 || code == 503) && attempt + 1 < max_attempts => {
                    tracing::debug!(%peer, key = %auth.key_name(), host = %target.host, attempt, status = code, "retrying upstream CONNECT");
                    drop((u, bytes, end));
                    self.rotator.wait_if_rotating().await;
                    tokio::time::sleep(Duration::from_millis(backoffs_ms[attempt])).await;
                }
                Ok((u, bytes, end, code)) => {
                    selected = Some((u, bytes, end, code, ip));
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt + 1 < max_attempts {
                        self.rotator.wait_if_rotating().await;
                        tokio::time::sleep(Duration::from_millis(backoffs_ms[attempt])).await;
                    }
                }
            }
        }

        let Some((mut upstream, resp_bytes, resp_end, status, ip)) = selected else {
            let err = last_err.unwrap_or_else(|| anyhow::anyhow!("upstream dial failed"));
            Metrics::inc(&self.metrics.upstream_errors);
            tracing::warn!(%peer, key = %auth.key_name(), host = %target.host, error = %err, "upstream dial failed");
            self.log_usage(&auth, &method, &target, Some("upstream_dial_failed"), 0, 0)
                .await;
            self.maybe_rotate(err.to_string()).await;
            let _ = write_simple(client, 502, "Bad Gateway").await;
            return Ok(());
        };
        if status != 200 {
            Metrics::inc(&self.metrics.upstream_errors);
            tracing::warn!(%peer, key = %auth.key_name(), host = %target.host, status, "upstream CONNECT rejected");
            self.log_usage(&auth, &method, &target, Some("upstream_rejected"), 0, 0)
                .await;
            if status == 429 || status >= 500 || status == 407 {
                self.maybe_rotate(format!("upstream_connect_{status}")).await;
            }
            let _ = write_simple(client, if status == 429 { 429 } else { 502 }, "Bad Gateway").await;
            return Ok(());
        }

        Metrics::inc(&self.metrics.allowed);
        tracing::info!(
            %peer,
            key = %auth.key_name(),
            %method,
            host = %target.host,
            port = target.port,
            resolved = %ip,
            tls = _is_tls,
            "tunnel opened"
        );

        let client_leftover = bytes[head_end..].to_vec();
        let upstream_leftover = resp_bytes[resp_end..].to_vec();
        let setup_timeout = Duration::from_secs(self.cfg.connect_timeout_secs);
        if is_connect {
            tokio::time::timeout(setup_timeout, async {
                client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
                client.flush().await
            })
            .await
            .context("client CONNECT response timeout")??;
        } else {
            // Origin-form request over the established tunnel.
            let origin_path = origin_form(&path);
            let rewritten = rewrite_request_head(&method, &origin_path, &target, req.headers)?;
            tokio::time::timeout(setup_timeout, async {
                upstream.write_all(rewritten.as_bytes()).await?;
                upstream.write_all(&client_leftover).await?;
                upstream.flush().await
            })
            .await
            .context("upstream request write timeout")??;
        }
        let client_leftover = if is_connect { client_leftover } else { Vec::new() };

        let (cr, cw) = tokio::io::split(&mut *client);
        let (ur, uw) = tokio::io::split(&mut upstream);
        let m_in = Arc::clone(&self.metrics);
        let m_out = Arc::clone(&self.metrics);

        let bytes_before = (
            self.metrics.bytes_in.load(Ordering::Relaxed),
            self.metrics.bytes_out.load(Ordering::Relaxed),
        );
        let limiter = if auth.is_public() {
            Some(Arc::clone(&self.public_limiter))
        } else {
            None
        };
        let idle_timeout = if self.cfg.idle_timeout_secs > 0 {
            Some(Duration::from_secs(self.cfg.idle_timeout_secs))
        } else {
            None
        };
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let up = pump(
            client_leftover,
            cr,
            uw,
            m_in,
            limiter.clone(),
            false,
            idle_timeout,
            cancel_tx.clone(),
            cancel_rx.clone(),
        );
        let down = pump(
            upstream_leftover,
            ur,
            cw,
            m_out,
            limiter,
            true,
            idle_timeout,
            cancel_tx,
            cancel_rx,
        );
        let _ = tokio::join!(up, down);
        self.log_usage(
            &auth,
            &method,
            &target,
            None,
            self.metrics
                .bytes_in
                .load(Ordering::Relaxed)
                .saturating_sub(bytes_before.0),
            self.metrics
                .bytes_out
                .load(Ordering::Relaxed)
                .saturating_sub(bytes_before.1),
        )
        .await;
        Ok(())
    }

    async fn log_usage(
        &self,
        auth: &ClientAuth,
        method: &str,
        target: &Target,
        reason: Option<&str>,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        db_sync::record_usage_if_context(UsageRecord {
            key_name: auth.key_name(),
            method,
            host: &target.host,
            port: target.port,
            allowed: reason.is_none(),
            reason,
            bytes_in,
            bytes_out,
        })
        .await;
    }

    async fn connect_upstream_tunnel(&self, authority: &str) -> Result<(TcpStream, Vec<u8>, usize, u16)> {
        let timeout = Duration::from_secs(self.cfg.upstream_connect_timeout_secs);
        tokio::time::timeout(timeout, async {
            let mut upstream = self.dial_upstream().await?;
            let connect_head = self.upstream_connect_head(authority);
            upstream.write_all(connect_head.as_bytes()).await?;
            upstream.flush().await?;
            let (resp_bytes, resp_end) = read_head(&mut upstream, 8192).await?;
            let mut resp_hdrs = [httparse::EMPTY_HEADER; 64];
            let mut response = httparse::Response::new(&mut resp_hdrs);
            let status = match response.parse(&resp_bytes[..resp_end]) {
                Ok(httparse::Status::Complete(_)) => response.code.unwrap_or(502),
                _ => 502,
            };
            Ok((upstream, resp_bytes, resp_end, status))
        })
        .await
        .context("upstream proxy CONNECT timeout")?
    }

    async fn dial_upstream(&self) -> Result<TcpStream> {
        let stream = tokio::time::timeout(
            Duration::from_secs(self.cfg.upstream_connect_timeout_secs),
            TcpStream::connect(self.cfg.upstream),
        )
        .await
        .context("upstream proxy connect timeout")?
        .with_context(|| format!("connecting to upstream {}", self.cfg.upstream))?;
        configure_stream(&stream);
        Ok(stream)
    }

    fn upstream_connect_head(&self, authority: &str) -> String {
        let mut head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some((user, pass)) = &self.cfg.upstream_auth {
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            head.push_str("Proxy-Authorization: Basic ");
            head.push_str(&token);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        head
    }

    async fn maybe_rotate(&self, reason: String) {
        if !self.cfg.auto_rotate {
            return;
        }
        let rotator = Arc::clone(&self.rotator);
        tokio::spawn(async move {
            if let Err(err) = rotator.rotate(&reason, false).await {
                tracing::debug!(error = %err, "auto rotation skipped/failed");
            }
        });
    }
}

struct ActiveGuard(Arc<Metrics>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

fn auth_key_label(token: &str) -> String {
    // Never log raw tokens; only a short non-reversible fingerprint.
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(token.as_bytes())[..4])
}

/// Read raw bytes up to and including `\r\n\r\n` from a stream without
/// buffering beyond the returned vector (so leftover body bytes are preserved).
pub(crate) async fn read_head<S: AsyncReadExt + Unpin>(stream: &mut S, max_bytes: usize) -> Result<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            return Ok((buf, pos + 4));
        }
        if buf.len() >= max_bytes {
            bail!("HTTP headers exceed limit");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("connection closed before end of headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn origin_form(uri: &str) -> String {
    if let Some(rest) = uri.split_once("://").and_then(|(_, r)| r.split_once('/')) {
        format!("/{}", rest.1)
    } else {
        "/".to_string()
    }
}

/// Strip proxy-specific headers and hop-by-hop headers named in `Connection`.
fn rewrite_request_head(
    method: &str,
    origin_path: &str,
    target: &Target,
    headers: &[httparse::Header<'_>],
) -> Result<String> {
    let mut out = format!("{method} {origin_path} HTTP/1.1\r\n");
    let mut hop = Vec::new();
    for h in headers {
        if h.name.eq_ignore_ascii_case("connection")
            && let Ok(v) = std::str::from_utf8(h.value)
        {
            for token in v.split(',') {
                hop.push(token.trim().to_ascii_lowercase());
            }
        }
    }
    for h in headers {
        let name = h.name.to_ascii_lowercase();
        if name == "connection"
            || name == "proxy-authorization"
            || name == "proxy-connection"
            || name == "proxy-authenticate"
            || name == "keep-alive"
            || name == "te"
            || name == "trailer"
            || hop.contains(&name)
        {
            continue;
        }
        let value = std::str::from_utf8(h.value).context("non-UTF8 header value")?;
        out.push_str(&format!("{}: {}\r\n", h.name, value.trim()));
    }
    if !headers.iter().any(|h| h.name.eq_ignore_ascii_case("host")) {
        out.push_str(&format!("Host: {}\r\n", target.authority()));
    }
    out.push_str("\r\n");
    Ok(out)
}

/// Full-duplex copy with 64 KiB buffers, byte accounting, optional bandwidth limit,
/// idle timeout, clean half-close, and fast error cancellation.
#[allow(clippy::too_many_arguments)]
async fn pump<RR, WW>(
    initial: Vec<u8>,
    mut reader: RR,
    mut writer: WW,
    metrics: Arc<Metrics>,
    limiter: Option<Arc<BandwidthLimiter>>,
    outbound: bool,
    idle_timeout: Option<Duration>,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()>
where
    RR: AsyncReadExt + Unpin,
    WW: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; COPY_BUF];
    if !initial.is_empty() {
        if let Some(lim) = &limiter {
            lim.acquire(initial.len()).await;
        }
        if let Err(err) = writer.write_all(&initial).await {
            let _ = writer.shutdown().await;
            let _ = cancel_tx.send(true);
            return Err(err.into());
        }
        if let Err(err) = writer.flush().await {
            let _ = writer.shutdown().await;
            let _ = cancel_tx.send(true);
            return Err(err.into());
        }
        if outbound {
            metrics.add_out(initial.len() as u64);
        } else {
            metrics.add_in(initial.len() as u64);
        }
    }
    loop {
        let read_res = if let Some(idle) = idle_timeout {
            tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        let _ = writer.shutdown().await;
                        return Ok(());
                    }
                    continue;
                }
                res = tokio::time::timeout(idle, reader.read(&mut buf)) => res,
            }
        } else {
            tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        let _ = writer.shutdown().await;
                        return Ok(());
                    }
                    continue;
                }
                res = reader.read(&mut buf) => Ok(res),
            }
        };
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => {
                let _ = writer.shutdown().await;
                let _ = cancel_tx.send(true);
                return Err(err.into());
            }
            Err(_) => {
                let _ = writer.shutdown().await;
                let _ = cancel_tx.send(true);
                bail!("tunnel idle timeout");
            }
        };
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        if let Some(lim) = &limiter {
            lim.acquire(n).await;
        }
        if let Err(err) = writer.write_all(&buf[..n]).await {
            let _ = writer.shutdown().await;
            let _ = cancel_tx.send(true);
            return Err(err.into());
        }
        if let Err(err) = writer.flush().await {
            let _ = writer.shutdown().await;
            let _ = cancel_tx.send(true);
            return Err(err.into());
        }
        if outbound {
            metrics.add_out(n as u64);
        } else {
            metrics.add_in(n as u64);
        }
    }
}

async fn write_simple<S: AsyncWriteExt + Unpin>(stream: &mut S, code: u16, reason: &str) -> Result<()> {
    write_simple_with_retry(stream, code, reason, 0).await
}

async fn write_simple_with_retry<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    code: u16,
    reason: &str,
    retry_after: u64,
) -> Result<()> {
    let body = format!("fastvpnrelay: {code} {reason}\n");
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if retry_after > 0 {
        head.push_str(&format!("Retry-After: {retry_after}\r\n"));
    }
    if code == 407 {
        head.push_str("Proxy-Authenticate: Basic realm=\"fastvpnrelay\"\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn write_407<S: AsyncWriteExt + Unpin>(stream: &mut S) -> Result<()> {
    write_simple_with_retry(stream, 407, "Proxy Authentication Required", 0).await
}

pub async fn bind(addr: &SocketAddr) -> Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(*addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.bind(&(*addr).into())?;
    socket.listen(256)?;
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from_std(socket.into())?)
}

pub(crate) fn configure_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let s = SockRef::from(stream);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    let _ = s.set_tcp_keepalive(&ka);
    let _ = s.set_send_buffer_size(65_536);
    let _ = s.set_recv_buffer_size(65_536);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_form_and_header_rewrite() {
        assert_eq!(origin_form("http://example.com/a/b?q=1"), "/a/b?q=1");
        assert_eq!(origin_form("https://example.com:8443"), "/");
        let raw = "GET /x HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic abc\r\nProxy-Connection: keep-alive\r\nConnection: X-Foo\r\nX-Foo: bye\r\nUser-Agent: test\r\n\r\n";
        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut req = httparse::Request::new(&mut headers);
        assert!(req.parse(raw.as_bytes()).unwrap().is_complete());
        let out = rewrite_request_head(
            "GET",
            "/x",
            &Target {
                host: "example.com".into(),
                port: 80,
            },
            req.headers,
        )
        .unwrap();
        assert!(out.contains("Host: example.com"));
        assert!(out.contains("User-Agent: test"));
        assert!(!out.contains("Proxy-Authorization"));
        assert!(!out.contains("Proxy-Connection"));
        assert!(!out.contains("X-Foo"));
    }

    #[tokio::test]
    async fn bandwidth_limiter_throttles_beyond_capacity() {
        let lim = BandwidthLimiter::new(100_000);
        // Drain the initial burst capacity (100_000 bytes).
        lim.acquire(100_000).await;
        let start = std::time::Instant::now();
        // Next 20_000 bytes at 100_000 B/s should take ~200ms.
        lim.acquire(20_000).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(150),
            "expected throttling >= 150ms, got {elapsed:?}"
        );
    }
}
