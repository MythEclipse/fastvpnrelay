//! Proxy core: TLS termination, key auth, SSRF policy, rate limiting, and pure-Rust VPN egress.
pub mod admin;
pub mod auth;
pub mod config;
pub mod db_sync;
pub mod policy;
pub mod relay;
pub mod sanitize;
pub mod serve;
pub mod vpn;
