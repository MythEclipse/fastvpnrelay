# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Authenticated public HTTPS proxy relay in front of the private FastVPN egress.** A Rust/Tokio/rustls relay serves `HTTPS_PROXY` on `:18443` with Caddy-managed TLS hot-reload, a loopback-only HTTP proxy on `:18890`, and a loopback admin API on `:18900` (`/health`, `/status`, `/metrics`, `POST /rotate`). Clients authenticate with revocable relay tokens whose SHA-256 hashes live in `/etc/fastvpnrelay/tokens.json`; the VPN credentials and `:18888` upstream stay on orangevps.
- **SSRF, rate-limit and concurrency protections.** Private/loopback/link-local/CGNAT/metadata addresses and risky ports are denied before dialing, DNS is validated and pinned to the resolved IP for upstream CONNECT, and keys carry per-minute and concurrency caps with hot reload for revocation.
- **CI, artifact deployment and verification manifest.** GitHub Actions runs `cargo fmt`, `cargo clippy` and `cargo test`, builds the release binary, and triggers a restricted forced command on orangevps that downloads the artifact with `gh`, swaps `/opt/fastvpnrelay/current`, and restarts `fastvpnrelay.service` with a `/health` check. `.hermes/environment.json` pins the local verification readiness probe to `/health` on port `18900`.

### Fixed

- **The relay now stays alive in production.** `Relay::run` awaits a pending future after spawning its listeners so the systemd service does not exit immediately after startup; deploy uses an atomic symlink swap and safe rollback, and the forced command parses `SSH_ORIGINAL_COMMAND` and extracts the artifact tarball.
- **IPv6-first DNS answers no longer break upstream CONNECT.** Target resolution prefers the IPv4 address when available, because the OpenVPN/Gluetun egress is IPv4-only and rejected IPv6 literals with HTTP 503; covered by a unit test.
- **Watchdog status JSON is read in full.** Loopback responses are read to EOF (capped at 1 MiB) instead of stopping at the first TCP segment, so `/status` reports the real watchdog state rather than `null`.
