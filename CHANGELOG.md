# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Laravel for Rust 0.5 + Halogen 0.7 control plane.** The crate is now a Laravel for Rust application with a Halogen admin panel at `/admin` (`RelayKeyResource`, `RelayUsageResource`, `GenerateKey`/`RotateKey`/`RotateVpn` actions, `AdminPolicy`/`RelayKeyPolicy`/`RelayUsagePolicy` gates). Relay keys (`relay_keys`) and per-request usage (`relay_usages`) live in SQLite (`/var/lib/fastvpnrelay/relay.sqlite`, WAL); a scoped 3-second tick mirrors enabled keys into the 0600 `tokens.json` and hot-reloads `KeyStore`, and legacy `tokens.json` keys are imported into SQLite once on first boot. The proxy hot path moved to `src/proxy/`; console management moved to `relay:token-add`, `relay:token-revoke`, `relay:token-list`, `relay:status`, `relay:rotate`, `relay:import-tokens`, plus `make:halogen-user`. The public TLS listener now serves both the proxy protocol and the Laravel router (`/`, `/up`, `/admin`). Deploy packaging includes `resources/` and `public/build/`, runs `migrate --force`, and the service reads `/etc/fastvpnrelay/app.env`.
- **Authenticated public HTTPS proxy relay in front of the private FastVPN egress.** A Rust/Tokio/rustls relay serves `HTTPS_PROXY` on `:18443` with Caddy-managed TLS hot-reload, a loopback-only HTTP proxy on `:18890`, and a loopback admin API on `:18900` (`/health`, `/status`, `/metrics`, `POST /rotate`). Clients authenticate with revocable relay tokens whose SHA-256 hashes live in `/etc/fastvpnrelay/tokens.json`; the VPN credentials and `:18888` upstream stay on orangevps.
- **SSRF, rate-limit and concurrency protections.** Private/loopback/link-local/CGNAT/metadata addresses and risky ports are denied before dialing, DNS is validated and pinned to the resolved IP for upstream CONNECT, and keys carry per-minute and concurrency caps with hot reload for revocation.
- **CI, artifact deployment and verification manifest.** GitHub Actions runs `cargo fmt`, `cargo clippy` and `cargo test`, builds the release binary, and triggers a restricted forced command on orangevps that downloads the artifact with `gh`, swaps `/opt/fastvpnrelay/current`, and restarts `fastvpnrelay.service` with a `/health` check. `.hermes/environment.json` pins the local verification readiness probe to `/health` on port `18900`.
- **Tag-driven releases and multi-arch container image.** `release.yml` validates the `v*` tag against `Cargo.toml`, builds static musl binaries once for amd64 and arm64, attaches `fastvpnrelay-linux-<arch>.tar.gz` plus SHA-256 checksums to the GitHub Release, and publishes `ghcr.io/mytheclipse/fastvpnrelay:<version>` / `:latest` for `linux/amd64` and `linux/arm64` from a single-stage `alpine:3.21` `Dockerfile` with `ca-certificates`, a non-root user and a `/health` check.

### Changed

- **Unified CI/CD pipeline.** `ci.yml` builds frontend assets once and shares them with the Rust checks; `deploy.yml` now builds a static `x86_64-unknown-linux-musl` release binary and uploads the same `fastvpnrelay-linux-amd64` artifact consumed by the orangevps forced command.

### Fixed

- **The Halogen panel generates `https://` asset URLs behind the TLS listener.** The in-process TLS terminator in `src/proxy/serve.rs` now strips every client-supplied `Forwarded`/`X-Forwarded-*` header and sets `X-Forwarded-Proto: https` itself, and `src/app.rs` trusts those forwarded headers (`trust_proxies(["*"])`), so panel assets and redirects are no longer rendered as `http://` (which browsers blocked as mixed content and left the login form dead). Covered by `tests/halogen_panel.rs::panel_assets_follow_the_https_scheme`.
- **The relay now stays alive in production.** `Relay::run` awaits a pending future after spawning its listeners so the systemd service does not exit immediately after startup; deploy uses an atomic symlink swap and safe rollback, and the forced command parses `SSH_ORIGINAL_COMMAND` and extracts the artifact tarball.
- **IPv6-first DNS answers no longer break upstream CONNECT.** Target resolution prefers the IPv4 address when available, because the OpenVPN/Gluetun egress is IPv4-only and rejected IPv6 literals with HTTP 503; covered by a unit test.
- **Watchdog status JSON is read in full.** Loopback responses are read to EOF (capped at 1 MiB) instead of stopping at the first TCP segment, so `/status` reports the real watchdog state rather than `null`.
