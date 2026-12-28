<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="public/images/brand-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="public/images/brand-logo-light.svg">
    <img alt="FastVPN Relay" src="public/images/brand-logo-dark.svg" height="56">
  </picture>
</p>

<p align="center">
  <strong>Pure Native Rust HTTPS Proxy Relay with Built-In Userspace OpenVPN &amp; WireGuard Egress</strong>
</p>

<p align="center">
  <img alt="FastVPN Relay Pixel Art Banner" src="public/og-image.png" width="760">
</p>

<p align="center">
  <code>Pure Rust VPN</code> · <code>OpenVPN + WireGuard</code> · <code>smoltcp</code> · <code>boringtun</code> · <code>Public 512 KiB/s</code> · <code>Auth Unlimited</code> · <code>SSRF Guard</code>
</p>

Public &amp; authenticated HTTP/HTTPS proxy relay with a **100% pure native Rust
userspace VPN egress engine** supporting both **OpenVPN (`.ovpn`)** and
**WireGuard (`.conf`)** over a shared `smoltcp` TCP/IP stack — no Docker, no
Gluetun, no watchdog sidecar, and no `tun0` device required. Public traffic works
out of the box with a shared 512 KiB/s global bandwidth cap, while authenticated
clients using a revocable relay token get unlimited bandwidth; VPN credentials
never leave the server.

The relay is a single Laravel for Rust (0.5) crate with a Halogen (0.7) admin
panel styled after 9Router (`#E56A4A` coral + pixel-art branding): the proxy hot
path lives in `src/proxy/`, the native VPN engine lives in `src/proxy/vpn/`,
keys and usage are stored in SQLite and managed from `/admin`, and the same
binary serves the Laravel application (`migrate`, `relay:*` console commands)
and the proxy (`serve`).

## How it works

```
client ──(TLS, optional token)──▶ fastvpnrelay :18443
                                     │  ├── /                → 302 /admin
                                     │  ├── /admin/overview  → 9Router-style Halogen Dashboard
                                     │  ├── /api/vpn, /api/rotate → VPN Status & Rotation API
                                     │  ├── /api/region      → Per-request region egress API
                                     │  │
                                     │  └── Dial <validated public IP>:<port>
                                     │      (wait_if_rotating + retry)
                                     ▼
                       Pure Rust Userspace VPN Engine
                        (smoltcp 256 KiB TCP window)
                       ├── OpenVPN v2 (rustls + AEAD/CBC)
                       └── WireGuard (boringtun)
                                     │
                                     ▼
                                   internet
```

- **Pure native Rust VPN egress** (`src/proxy/vpn/`):
  - **OpenVPN v2** (`.ovpn`, TCP/UDP): `rustls` control channel with inline
    `<ca>` verification, `tls-auth` / `tls-crypt`, `key_method=2` PRF,
    `PUSH_REPLY` parsing, compression stubs (`comp-lzo no` / `compress stub` /
    `stub-v2`), pre-initialized AEAD ciphers (`AES-256-GCM`, `AES-128-GCM`,
    `CHACHA20-POLY1305`) and `AES-CBC+HMAC`, split full-duplex RX/TX tasks, and
    TX write batching (up to 16 packets per syscall).
  - **WireGuard** (`.conf`): `boringtun` userspace Noise_IKpsk2 tunnel over
    UDP with keepalives and zero kernel interface setup.
  - **Shared `smoltcp` userspace TCP/IP stack** with 256 KiB TCP windows,
    batch packet draining (up to 64 packets/poll), and `api.ipify.org` exit IP
    probing.
  - **Zero-downtime make-before-break rotation** (~1.5s live on OpenVPN TCP)
    with cooldown gating, in-flight deduplication, and automatic reconnect if a
    tunnel drops.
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
  Only SHA-256 hashes of tokens are stored. Enabled keys are mirrored to the
  0600 `/etc/fastvpnrelay/tokens.json` only when the key set changes (no
  redundant disk rewrites), hot-reloading the in-memory `KeyStore`.
- SSRF protection: private, loopback, link-local, CGNAT/Tailscale, multicast
  and cloud metadata addresses are refused; DNS is resolved and checked before
  dialing, and the validated IP is passed directly to the native VPN stack (no
  DNS rebinding). Default-denied ports: SSH, SMTP, IMAP, MySQL, Postgres, Redis.
- Per-token rate limit (rpm), concurrency cap, global connection cap,
  hot key reload (revocation takes effect without restart).
- Public no-auth mode is enabled by default (`public_no_auth = true`) and shares
  a global combined bandwidth cap (`public_bandwidth_bytes_per_sec = 524288`,
  512 KiB/s). Clients that present a valid relay token bypass the bandwidth cap
  (unlimited bandwidth); invalid or revoked tokens are still rejected with `407`.

## Native VPN Configuration

Select the protocol in `/etc/fastvpnrelay/config.toml` and place your profile
files inside `vpn_profiles_dir`:

```toml
# OpenVPN (.ovpn profiles, e.g. Namecheap FastVPN)
vpn_protocol = "openvpn"
vpn_profiles_dir = "/etc/fastvpnrelay/profiles"
# Two-line file: line 1 = username, line 2 = password
# (or set FASTVPNRELAY_VPN_USER / FASTVPNRELAY_VPN_PASS env vars)
vpn_auth_file = "/etc/fastvpnrelay/vpn.auth"
vpn_connect_timeout_secs = 20
tunnel_connect_timeout_secs = 12
```

To use WireGuard instead, switch `vpn_protocol` and drop `.conf` files into the
profiles directory:

```toml
vpn_protocol = "wireguard"
vpn_profiles_dir = "/etc/fastvpnrelay/profiles"
```

## Admin panel (Halogen)

`/` redirects to `/admin`, which opens the 9Router-inspired Halogen panel
(`src/admin/`) styled with pixel-art branding (`#E56A4A` coral-orange &
`#1a1a1a` obsidian), backed by session auth and the `AdminPolicy` gate:

- **Usage & Overview (`/admin/overview`)** — real-time telemetry dashboard with
  tabs for `Overview`, `Live Stream`, `By Key & Host`, `Rotation`, and `Errors`:
  5 KPI sparkline cards, live Relay Topology, sticky Live Requests Stream,
  Recharts Traffic Over Time chart, 7×24 Activity Heatmap, searchable/sortable
  key & host breakdowns, VPN exit status & rotation history, and one-click
  `Rotate VPN Now`.
- **Relay Keys (`/admin/keys`)** — list/create/edit keys, toggle `enabled`, with
  the `GenerateKey` and `RotateKey` actions. Creating a key shows the raw token
  exactly once; only its hash is persisted.
- **Relay Usages (`/admin/usage`)** — read-only log of allowed/denied proxy
  requests (`key_name`, `method`, `host`, `port`, `allowed`, `reason`, byte
  counters).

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
# Public (no key required when public_no_auth = true)
curl -s https://relay.asepharyana.my.id/api/vpn

# Trigger VPN exit rotation (respects rotate_cooldown_secs)
curl -s -X POST https://relay.asepharyana.my.id/api/rotate \
  -H "Content-Type: application/json" \
  -d '{"reason":"rate_limit_429"}'

# Authenticated (valid relay token; invalid/revoked tokens still return 401)
curl -s https://relay.asepharyana.my.id/api/vpn \
  -H "Authorization: Bearer $RELAY_TOKEN"

curl -s -X POST https://relay.asepharyana.my.id/api/rotate \
  -H "Authorization: Bearer $RELAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason":"rate_limit_429"}'
```

### Per-request region egress (`POST /api/region`)

`POST /api/region` sends **one** HTTP request through a tunnel dedicated to a
chosen region and returns the origin response. It is strictly per-request: the
globally active VPN tunnel, rotation state, and `POST /api/rotate` are **never**
changed. Region tunnels are created lazily on first use and reused per region
for the life of the process; they live in a separate pool from the global
tunnel.

This is not the same as `POST /api/rotate`: rotate changes the global exit for
every client, while `/api/region` only affects the single request that names
the region.

Auth and rate limiting mirror `POST /api/rotate`, with one difference: the
public region limit is its own per-IP window of **12 req / min**, independent of
rotate's global cooldown — calling `/api/region` never blocks `POST /api/rotate`,
and a rotate cooldown never blocks `/api/region`. Public callers (when
`public_no_auth = true`) use that window; a valid relay token bypasses the
public limiter. The same `blocked_ports`,
`allow_private_targets`, region allow/block lists, and `vpn_exclude_virtual`
policy apply. With `public_no_auth = false`, callers without a valid relay token
get `401`.

```bash
# Public (no key required when public_no_auth = true, 12 req/min per IP)
curl -s -X POST https://relay.asepharyana.my.id/api/region \
  -H "Content-Type: application/json" \
  -d '{"region":"SG","target":"example.com","port":443,"method":"GET","path":"/"}'

# Authenticated (bypasses the public limiter)
curl -s -X POST https://relay.asepharyana.my.id/api/region \
  -H "Authorization: Bearer $RELAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"region":"SG","target":"example.com","port":443,"method":"GET","path":"/"}'
```

Request body:

| Field | Required | Default | Notes |
| --- | --- | --- | --- |
| `region` | yes | — | Two-letter region code matching a profile filename (e.g. `SG`). Must pass `vpn_allowed_regions` / `vpn_blocked_regions`. |
| `target` | yes | — | Hostname or IP of the origin. Resolved and policy-checked like the proxy relay. |
| `port` | no | `443` | Must pass the port policy. |
| `method` | no | `GET` | Uppercased; no spaces or control characters. |
| `path` | no | `/` | Must start with `/`. |

Success (`200`) returns the origin status and body along with the request
echo:

```json
{
  "ok": true,
  "region": "SG",
  "target": "example.com",
  "port": 443,
  "method": "GET",
  "path": "/",
  "status": 200,
  "body": "<origin response body>"
}
```

Errors return `{ "ok": false, "error": "..." }`:

- `400` — malformed JSON, missing/invalid `region` or `target`, bad `method` or `path`.
- `401` — an `Authorization`/`X-API-Key` token was supplied but is invalid or revoked.
- `403` — destination blocked by port or SSRF policy.
- `429` — public rate limit hit (`Retry-After` header set).
- `502` — no VPN profiles for that region, tunnel dial failed, resolve failed, or origin read failed.
- `503` — proxy configuration or native VPN engine unavailable.
- `504` — region tunnel dial or origin read timed out.

If the active dialer cannot provide per-region egress it returns a clear error
(`per-region egress is not supported by this dialer`) rather than mutating
global state.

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
binary plus `resources/` and `public/` (including pixel-art logos, favicon, OG
image, webmanifest, and built Halogen assets), and invokes a restricted forced
command on orangevps (`deploy <run_id> <sha>`) which downloads the artifact
with `gh`, runs `migrate --force`, swaps `/opt/fastvpnrelay/current`,
restarts the systemd service, and verifies `/health` with automatic rollback.
