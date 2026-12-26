# fastvpnrelay

Authenticated public HTTP/HTTPS proxy relay in front of the private FastVPN
(Namecheap / Gluetun) egress proxy on orangevps. Public clients receive a
revocable relay token; the VPN login and the local `:18888` proxy never leave
the server.

The relay is a single Laravel for Rust (0.5) crate with a Halogen (0.7) admin
panel: the proxy hot path lives in `src/proxy/`, keys and usage are stored in
SQLite and managed from `/admin`, and the same binary serves the Laravel
application (`migrate`, `relay:*` console commands) and the proxy (`serve`).

## How it works

```
public client ──(TLS + relay token)──▶ fastvpnrelay :18443
                                          │  ├── /admin, /up, /  → Laravel + Halogen
                                          │  │
                                          │  └── CONNECT <validated public IP>:<port>
                                          ▼
                                   FastVPN proxy :18888 (loopback only)
                                          │
                                          ▼
                                   Namecheap OpenVPN exit (Gluetun)
                                          │
                                          ▼
                                        internet
```

- Rust + Tokio + rustls, full-duplex 64 KiB streaming (SSE, WebSocket, large
  uploads/downloads); no request/response buffering.
- HTTPS proxy and Halogen admin panel on `0.0.0.0:18443`
  (`HTTPS_PROXY=https://relay.asepharyana.my.id:18443`), TLS certificate issued
  and renewed by Caddy, hot-reloaded on file change. Non-proxy requests are
  dispatched to the Laravel axum router.
- Loopback-only plain HTTP proxy on `127.0.0.1:18890` for local tools.
- Loopback-only admin API on `127.0.0.1:18900`: `/health`, `/status`,
  `/metrics`, `POST /rotate` (admin token required).
- Control plane: relay keys (`relay_keys`) and per-request usage
  (`relay_usages`) in SQLite (`/var/lib/fastvpnrelay/relay.sqlite`, WAL).
  Only SHA-256 hashes of tokens are stored. A scoped tick mirrors enabled keys
  from SQLite to the 0600 `/etc/fastvpnrelay/tokens.json` every 3 seconds and
  hot-reloads the in-memory `KeyStore`; legacy `tokens.json` entries are
  imported into SQLite once on first boot.
- Optional upstream proxy credentials are read from
  `FASTVPNRELAY_UPSTREAM_USER`/`FASTVPNRELAY_UPSTREAM_PASS` and only injected on
  the loopback hop; all client auth headers are stripped.
- SSRF protection: private, loopback, link-local, CGNAT/Tailscale, multicast
  and cloud metadata addresses are refused; DNS is resolved and checked before
  dialing, and the validated IP is used for the upstream CONNECT (no DNS
  rebinding). Default-denied ports: SSH, SMTP, IMAP, MySQL, Postgres, Redis.
- Per-token rate limit (rpm), concurrency cap, global connection cap,
  hot key reload (revocation takes effect without restart).
- Public no-auth mode is enabled by default (`public_no_auth = true`) and shares
  a global combined bandwidth cap (`public_bandwidth_bytes_per_sec = 524288`,
  512 KiB/s). Clients that present a valid relay token bypass the bandwidth cap
  (unlimited bandwidth); invalid or revoked tokens are still rejected with `407`.
- Optional VPN exit rotation through the loopback watchdog at
  `127.0.0.1:18889/rotate` with cooldown and in-flight deduplication.

## Admin panel (Halogen)

`/admin` is the Halogen panel (`src/admin/`), backed by session auth and the
`AdminPolicy` gate:

- **Relay Keys** — list/create/edit keys, toggle `enabled`, with the
  `GenerateKey` and `RotateKey` actions. Creating a key shows the raw token
  exactly once; only its hash is persisted.
- **Relay Usages** — read-only log of allowed/denied proxy requests
  (`key_name`, `method`, `host`, `port`, `allowed`, `reason`, byte counters).
- **Rotate VPN** — asks the watchdog for a new exit IP.

Create the first panel user with:

```bash
sudo FASTVPNRELAY_CONFIG=/etc/fastvpnrelay/config.toml \
  /opt/fastvpnrelay/current/fastvpnrelay make:halogen-user \
  --name Admin --email admin@example.com --password '...' --verified
```

## Usage

### Public (no auth, 512 KiB/s global bandwidth cap)

Requests without a token are accepted when `public_no_auth = true` and share a
global bandwidth limit (`public_bandwidth_bytes_per_sec = 524288`, ~4.2 Mbps).

```bash
# Client (curl)
curl -x https://relay.asepharyana.my.id:18443 https://api.ipify.org

# Generic environment
export HTTPS_PROXY=https://relay.asepharyana.my.id:18443
export ALL_PROXY=$HTTPS_PROXY
```

### Authenticated (unlimited bandwidth, per-key RPM & concurrency caps)

```bash
# Client (curl)
curl -x https://relay.asepharyana.my.id:18443 \
     -U "relay:$RELAY_TOKEN" https://api.ipify.org

# Generic environment
export HTTPS_PROXY="https://relay:${RELAY_TOKEN}@relay.asepharyana.my.id:18443"
export ALL_PROXY=$HTTPS_PROXY
```

### VPN Rotation API (public when `public_no_auth = true`, rate-limited)

Public `POST /api/rotate` is rate-limited to **1 req / 5s globally** and
**12 req / min per IP** (`429 Too Many Requests` with `Retry-After`).
Public `GET /api/vpn` is limited to **30 req / min per IP**. Authenticated
requests with a valid relay token bypass the public rate limit (still
respecting `rotate_cooldown_secs`).

```bash
# Check current VPN exit profile and IP (no key required)
curl -s https://relay.asepharyana.my.id/api/vpn

# Trigger VPN exit rotation (respects rotate_cooldown_secs)
curl -s -X POST https://relay.asepharyana.my.id/api/rotate \
  -H "Content-Type: application/json" \
  -d '{"reason":"rate_limit_429"}'

# Optional: pass a valid relay token (invalid/revoked tokens still return 401)
curl -s -X POST https://relay.asepharyana.my.id/api/rotate \
  -H "Authorization: Bearer $RELAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason":"rate_limit_429"}'
```

Basic (`Proxy-Authorization: Basic <base64>`) and Bearer
(`Proxy-Authorization: Bearer <token>`) are both accepted. For plain HTTP
requests through the proxy, clients may also send `Authorization: Bearer`.

## Operations (on orangevps)

```bash
# Key management from the console (prefer the /admin panel)
sudo /opt/fastvpnrelay/current/fastvpnrelay relay:token-add alice --rpm 60 --max-concurrent 8
sudo /opt/fastvpnrelay/current/fastvpnrelay relay:token-list
sudo /opt/fastvpnrelay/current/fastvpnrelay relay:token-revoke alice
sudo /opt/fastvpnrelay/current/fastvpnrelay relay:status
sudo /opt/fastvpnrelay/current/fastvpnrelay relay:rotate --force
sudo /opt/fastvpnrelay/current/fastvpnrelay relay:import-tokens

# Status / metrics / manual rotation (loopback admin API)
curl -s http://127.0.0.1:18900/status | jq
curl -s http://127.0.0.1:18900/metrics
sudo FASTVPNRELAY_ADMIN_TOKEN="$(cat /etc/fastvpnrelay/admin.token)" \
  /opt/fastvpnrelay/current/fastvpnrelay relay:rotate --force

systemctl status fastvpnrelay
journalctl -u fastvpnrelay -f
```

The production service reads `/etc/fastvpnrelay/app.env` (Laravel env, 0600)
and `/etc/fastvpnrelay/config.toml` (relay config, no secrets).

## Development

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
npm run types:check && npm run check && npm run build
cargo build --release
```

Tests run against SQLite in memory:

```bash
APP_ENV=testing APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
DB_CONNECTION=sqlite DATABASE_URL='sqlite::memory:' cargo test
```

Deployments are built and published from GitHub Actions: the `deploy` job
builds the frontend (`npm run build`), builds the release binary, packages the
binary plus `resources/` and `public/build/`, and invokes a restricted forced
command on orangevps (`deploy <run_id> <sha>`) which downloads the artifact
with `gh`, runs `migrate --force`, swaps `/opt/fastvpnrelay/current`,
restarts the systemd service, and verifies `/health` with automatic rollback.
