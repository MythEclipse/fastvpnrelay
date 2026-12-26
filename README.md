# fastvpnrelay

Authenticated public HTTP/HTTPS proxy relay in front of the private FastVPN
(Namecheap / Gluetun) egress proxy on orangevps. Public clients receive a
revocable relay token; the VPN login and the local `:18888` proxy never leave
the server.

## How it works

```
public client ──(TLS + relay token)──▶ fastvpnrelay :18443
                                          │
                                          │ CONNECT <validated public IP>:<port>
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
- HTTPS proxy on `0.0.0.0:18443` (`HTTPS_PROXY=https://relay.asepharyana.my.id:18443`),
  TLS certificate issued and renewed by Caddy, hot-reloaded on file change.
- Loopback-only plain HTTP proxy on `127.0.0.1:18890` for local tools.
- Loopback-only admin API on `127.0.0.1:18900`: `/health`, `/status`,
  `/metrics`, `POST /rotate` (admin token required).
- Credentials: only SHA-256 hashes of relay tokens in
  `/etc/fastvpnrelay/tokens.json` (0600). Optional upstream proxy credentials
  are read from `FASTVPNRELAY_UPSTREAM_USER`/`FASTVPNRELAY_UPSTREAM_PASS` and
  only injected on the loopback hop; all client auth headers are stripped.
- SSRF protection: private, loopback, link-local, CGNAT/Tailscale, multicast
  and cloud metadata addresses are refused; DNS is resolved and checked before
  dialing, and the validated IP is used for the upstream CONNECT (no DNS
  rebinding). Default-denied ports: SSH, SMTP, IMAP, MySQL, Postgres, Redis.
- Per-token rate limit (rpm), concurrency cap, global connection cap,
  hot key reload (revocation takes effect without restart).
- Optional VPN exit rotation through the loopback watchdog at
  `127.0.0.1:18889/rotate` with cooldown and in-flight deduplication.

## Usage

```bash
# Client (curl)
curl -x https://relay.asepharyana.my.id:18443 \
     -U "relay:$RELAY_TOKEN" https://api.ipify.org

# Generic environment
export HTTPS_PROXY=https://relay.asepharyana.my.id:18443
export ALL_PROXY=$HTTPS_PROXY
```

Basic (`Proxy-Authorization: Basic <base64(user:token)>`) and Bearer
(`Proxy-Authorization: Bearer <token>`) are both accepted. For plain HTTP
requests through the proxy, clients may also send `Authorization: Bearer`.

## Operations (on orangevps)

```bash
# Create a key — the raw token is printed exactly once
sudo /opt/fastvpnrelay/current/fastvpnrelay token add alice --rpm 60 --max-concurrent 8

# List / revoke
sudo /opt/fastvpnrelay/current/fastvpnrelay token list
sudo /opt/fastvpnrelay/current/fastvpnrelay token revoke alice

# Status / metrics / manual rotation
curl -s http://127.0.0.1:18900/status | jq
curl -s http://127.0.0.1:18900/metrics
sudo FASTVPNRELAY_ADMIN_TOKEN="$(cat /etc/fastvpnrelay/admin.token)" \
  /opt/fastvpnrelay/current/fastvpnrelay rotate --reason manual

systemctl status fastvpnrelay
journalctl -u fastvpnrelay -f
```

## Development

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
cargo build --release
```

Deployments are built and published from GitHub Actions: the `deploy` job
invokes a restricted forced command on orangevps (`deploy <run_id> <sha>`)
which downloads the artifact with `gh`, swaps `/opt/fastvpnrelay/current`,
restarts the systemd service, and verifies `/health` with automatic rollback.
