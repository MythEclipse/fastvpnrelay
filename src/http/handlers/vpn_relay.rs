//! Vercel-compatible `ANY /api/relay` endpoint backed by `wreq` routed strictly
//! through the native Rust VPN tunnel (or a per-request region tunnel when
//! `x-vpn-region` is supplied).
//!
//! Authentication uses `x-relay-secret` ONLY so the incoming `Authorization`
//! header is passed through untouched to the upstream API.

use std::net::IpAddr;

use laravel::axum::body::Body;
use laravel::axum::response::Response;
use laravel::http::{StatusCode, header};
use laravel::prelude::*;
use laravel::stream::TryStreamExt;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::models::RelayKey;
use crate::proxy::auth::hash_token;
use crate::proxy::config::Config;
use crate::proxy::db_sync::{self, UsageRecord};
use crate::proxy::policy::{Target, is_public_ip};
use crate::proxy::sanitize;
use crate::proxy::vpn::bridge;

fn relay_error(status: StatusCode, message: impl Into<String>) -> Response {
    let body = json!({ "error": message.into() }).to_string();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn secret_matches(provided: &str, expected: &str) -> bool {
    let ha = Sha256::digest(provided.as_bytes());
    let hb = Sha256::digest(expected.as_bytes());
    bool::from(ha.as_slice().ct_eq(hb.as_slice()))
}

fn load_admin_token(cfg: &Config) -> Option<String> {
    if let Ok(tok) = std::env::var("FASTVPNRELAY_ADMIN_TOKEN")
        && !tok.trim().is_empty()
    {
        return Some(tok.trim().to_owned());
    }
    std::fs::read_to_string(&cfg.admin_token_file)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

async fn resolve_relay_caller(request: &Request, cfg: &Config) -> laravel::Result<Option<String>> {
    let secret = request
        .header("x-relay-secret")
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(provided) = secret {
        if let Some(ref expected) = cfg.relay_secret
            && secret_matches(provided, expected)
        {
            return Ok(Some("relay-secret".to_owned()));
        }
        if let Some(admin_tok) = load_admin_token(cfg)
            && secret_matches(provided, &admin_tok)
        {
            return Ok(Some("admin-relay".to_owned()));
        }
        let hash = hash_token(provided);
        let key = RelayKey::query()
            .filter(RelayKey::enabled.eq(true))
            .filter(RelayKey::token_hash.eq(&hash))
            .first()
            .await?;
        return Ok(key.map(|k| k.name));
    }

    if cfg.relay_secret.is_some() {
        return Ok(None);
    }
    if cfg.public_no_auth {
        return Ok(Some("public".to_owned()));
    }
    Ok(None)
}

/// `ANY /api/relay` — forwards an HTTP request via `wreq` through the VPN bridge,
/// stripping all proxy/edge/leak headers and streaming the upstream response back.
pub async fn handle(request: Request) -> laravel::Result<Response> {
    let Some(cfg) = db_sync::config() else {
        return Ok(relay_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy configuration unavailable",
        ));
    };

    let Some(caller) = resolve_relay_caller(&request, cfg).await? else {
        return Ok(relay_error(StatusCode::UNAUTHORIZED, "Unauthorized relay request"));
    };

    let Some(raw_target) = request
        .header("x-relay-target")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(relay_error(StatusCode::BAD_REQUEST, "Missing x-relay-target header"));
    };

    let origin = raw_target.trim_end_matches('/');
    let allow_http = cfg.allow_private_targets;
    let valid_scheme = origin.starts_with("https://") || (allow_http && origin.starts_with("http://"));
    if !valid_scheme {
        return Ok(relay_error(
            StatusCode::BAD_REQUEST,
            "x-relay-target must be an https origin",
        ));
    }

    let relay_path = request
        .header("x-relay-path")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    if !relay_path.starts_with('/') {
        return Ok(relay_error(StatusCode::BAD_REQUEST, "x-relay-path must start with '/'"));
    }

    let region = match request.header("x-vpn-region").map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let code = raw.to_ascii_uppercase();
            if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Ok(relay_error(
                    StatusCode::BAD_REQUEST,
                    "x-vpn-region must be a 2-letter code",
                ));
            }
            Some(code)
        }
        None => None,
    };

    let parse_url = format!("{origin}/");
    let Ok(target) = Target::parse(&parse_url, false) else {
        return Ok(relay_error(StatusCode::BAD_REQUEST, "Invalid x-relay-target origin"));
    };
    if !cfg.port_allowed(target.port) {
        return Ok(relay_error(StatusCode::FORBIDDEN, "blocked destination"));
    }
    if let Ok(ip) = target.host.parse::<IpAddr>()
        && !cfg.allow_private_targets
        && !is_public_ip(ip)
    {
        return Ok(relay_error(StatusCode::FORBIDDEN, "blocked destination"));
    }

    let Some(vpn) = db_sync::vpn() else {
        return Ok(relay_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "native VPN engine unavailable",
        ));
    };

    let method_str = request.method().as_str().to_owned();
    let Ok(wreq_method) = wreq::Method::from_bytes(method_str.as_bytes()) else {
        return Ok(relay_error(StatusCode::BAD_REQUEST, "Invalid HTTP method"));
    };

    let mut hop: Vec<String> = Vec::new();
    for val in request.headers().get_all(header::CONNECTION) {
        if let Ok(text) = val.to_str() {
            for token in text.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    hop.push(trimmed.to_owned());
                }
            }
        }
    }
    let hop_refs: Vec<&str> = hop.iter().map(String::as_str).collect();

    let mut out_headers = wreq::header::HeaderMap::new();
    for (name, value) in request.headers() {
        if sanitize::should_drop_relay_request_header(name.as_str(), &hop_refs) {
            continue;
        }
        if let (Ok(wname), Ok(wval)) = (
            wreq::header::HeaderName::from_bytes(name.as_str().as_bytes()),
            wreq::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out_headers.append(wname, wval);
        }
    }

    let body_bytes = if wreq_method != wreq::Method::GET && wreq_method != wreq::Method::HEAD {
        request.content().cloned()
    } else {
        None
    };
    let bytes_out = body_bytes.as_ref().map_or(0, |b| b.len() as u64);

    let client = match bridge::build_wreq_client(cfg, region.as_deref()).await {
        Ok(c) => c,
        Err(err) => {
            return Ok(relay_error(
                StatusCode::BAD_GATEWAY,
                format!("Relay client error: {err}"),
            ));
        }
    };

    let url = format!("{origin}{relay_path}");
    let mut req_builder = client.request(wreq_method, &url).headers(out_headers);
    if let Some(body) = body_bytes
        && !body.is_empty()
    {
        req_builder = req_builder.body(body);
    }

    let upstream = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            db_sync::record_usage_if_context(UsageRecord {
                key_name: &caller,
                method: &method_str,
                host: &target.host,
                port: target.port,
                allowed: false,
                reason: Some("upstream_relay_failed"),
                bytes_in: 0,
                bytes_out,
            })
            .await;
            if cfg.auto_rotate && region.is_none() {
                let vpn = std::sync::Arc::clone(vpn);
                let reason = err.to_string();
                tokio::spawn(async move {
                    let _ = vpn.rotate(&reason, false).await;
                });
            }
            return Ok(relay_error(
                StatusCode::BAD_GATEWAY,
                format!("Relay fetch failed: {err}"),
            ));
        }
    };

    db_sync::record_usage_if_context(UsageRecord {
        key_name: &caller,
        method: &method_str,
        host: &target.host,
        port: target.port,
        allowed: true,
        reason: None,
        bytes_in: 0,
        bytes_out,
    })
    .await;

    let mut builder = Response::builder().status(upstream.status().as_u16());
    for (name, value) in upstream.headers() {
        if sanitize::should_drop_response_header(name.as_str()) {
            continue;
        }
        if let (Ok(hname), Ok(hval)) = (
            header::HeaderName::from_bytes(name.as_str().as_bytes()),
            header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(hname, hval);
        }
    }

    let stream = upstream.bytes_stream().map_err(std::io::Error::other);
    Ok(builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| relay_error(StatusCode::BAD_GATEWAY, "Failed to build relay response")))
}
