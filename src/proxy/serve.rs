//! Combined server: public HTTPS CONNECT proxy and Laravel/Halogen admin
//! panel on the same TLS listener, plus a loopback HTTP proxy and a
//! loopback-only admin/watchdog endpoint.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use laravel::axum;
use laravel::axum::extract::ConnectInfo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;

use crate::proxy::admin;
use crate::proxy::auth::{KeyStore, RateConfig};
use crate::proxy::config::Config;
use crate::proxy::db_sync;
use crate::proxy::relay::{self, Relay};
use crate::proxy::vpn::EgressDialer;
use crate::proxy::vpn::manager::VpnManager;

pub async fn run() -> Result<()> {
    let config_path = std::env::args()
        .skip(1)
        .skip_while(|arg| arg != "--config")
        .nth(1)
        .map(std::path::PathBuf::from);
    let cfg = Arc::new(Config::load(config_path.as_deref())?);
    let keys = KeyStore::load(
        cfg.tokens_file.clone(),
        RateConfig {
            rpm: cfg.default_rpm,
            max_concurrent: cfg.default_max_concurrent,
        },
    )?;
    let vpn_mgr = VpnManager::new(Arc::clone(&cfg));
    vpn_mgr.start_background();
    let vpn: Arc<dyn EgressDialer> = vpn_mgr;
    db_sync::init(Arc::clone(&cfg), Arc::clone(&keys), Arc::clone(&vpn));
    let relay = Relay::new((*cfg).clone(), keys, Arc::clone(&vpn));
    db_sync::set_metrics(Arc::clone(&relay.metrics));
    // Boot Laravel once and re-use its axum router on the public TLS port.
    let app = crate::configure().create();
    app.boot().await.map_err(|e| anyhow::anyhow!("{e}"))?;
    let _logs = app.init_logging().ok();
    let router = Arc::new(app.clone().into_router());
    app.scope(async || -> Result<()> {
        let context = laravel::context::Context::current().context("application context unavailable")?;
        db_sync::set_context(context.clone());

        // Import existing tokens.json into SQLite once, then mirror Halogen
        // changes back into tokens.json so the proxy reloads within seconds.
        {
            let ctx = context.clone();
            tokio::spawn(async move {
                if let Err(err) = ctx.clone().scope(db_sync::import_legacy_tokens()).await {
                    tracing::error!(error = %err, "failed to import legacy tokens");
                }
                let mut tick = tokio::time::interval(Duration::from_secs(3));
                loop {
                    tick.tick().await;
                    if let Err(err) = ctx.clone().scope(db_sync::sync_db_to_file()).await {
                        tracing::warn!(error = %err, "failed to sync relay keys");
                    }
                }
            });
        }

        // Loopback HTTP proxy (127.0.0.1:18890) and loopback admin/watchdog API
        // (127.0.0.1:18900) stay unexposed to the public internet.
        let plain_listener = relay::bind(&cfg.local_listen).await?;
        let admin_listener = relay::bind(&cfg.admin_listen).await?;
        {
            let relay = Arc::clone(&relay);
            tokio::spawn(async move { relay.serve_plain(plain_listener).await });
        }
        {
            let relay = Arc::clone(&relay);
            tokio::spawn(async move { admin::serve(admin_listener, relay).await });
        }
        let listener = relay::bind(&cfg.public_listen).await?;
        tracing::info!(
            public = %cfg.public_listen,
            local = %cfg.local_listen,
            admin = %cfg.admin_listen,
            "fastvpnrelay (Laravel + Halogen) listening"
        );
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!(error = %err, "public accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            relay::configure_stream(&stream);
            let relay = Arc::clone(&relay);
            let router = Arc::clone(&router);
            tokio::spawn(async move {
                if let Err(err) = handle_tls_connection(stream, peer, relay, router).await {
                    tracing::debug!(%peer, error = %err, "connection ended");
                }
            });
        }
    })
    .await
}

async fn handle_tls_connection(
    stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    relay: Arc<Relay>,
    router: Arc<axum::Router>,
) -> Result<()> {
    let Some(tls_config) = relay.tls_config().await? else {
        bail!("TLS certificate not configured");
    };
    let mut tls = tokio::time::timeout(Duration::from_secs(15), TlsAcceptor::from(tls_config).accept(stream))
        .await
        .context("TLS handshake timeout")?
        .context("TLS handshake failed")?;

    let head = tokio::time::timeout(
        Duration::from_secs(relay.cfg.connect_timeout_secs),
        relay::read_head(&mut tls, relay.cfg.max_header_bytes),
    )
    .await
    .context("request header read timeout")??;
    let first_line = std::str::from_utf8(&head.0[..head.1.min(512)])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let is_proxy =
        first_line.starts_with("CONNECT ") || first_line.contains(" http://") || first_line.contains(" https://");

    if is_proxy {
        return relay.handle_pre(&mut tls, peer, true, head).await;
    }

    let service = (*router).clone().map_request(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        // This listener terminates TLS itself, so Laravel would otherwise build
        // every URL as http://. Drop any forwarded headers the client sent and
        // state the scheme here; the app trusts forwarded headers from its own
        // peer (see trust_proxies in src/app.rs).
        let headers = req.headers_mut();
        for name in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-forwarded-prefix",
            "x-forwarded-proto",
        ] {
            headers.remove(name);
        }
        headers.insert(
            axum::http::header::HeaderName::from_static("x-forwarded-proto"),
            axum::http::HeaderValue::from_static("https"),
        );
        req.map(axum::body::Body::new)
    });
    let io = PrefixedIo {
        prefix: head.0,
        offset: 0,
        inner: tls,
    };
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        .serve_connection(TokioIo::new(io), TowerToHyperService::new(service))
        .await;
    Ok(())
}

/// AsyncRead that replays already-read head bytes before delegating to the
/// underlying TLS stream, preserving any pipelined request body bytes.
struct PrefixedIo<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = self.prefix.len() - self.offset;
            let take = buf.remaining().min(remaining);
            let end = self.offset + take;
            buf.put_slice(&self.prefix[self.offset..end]);
            self.offset = end;
            if self.offset >= self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
