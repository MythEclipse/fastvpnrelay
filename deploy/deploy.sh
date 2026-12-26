#!/usr/bin/env bash
# Host-side deploy script invoked by /usr/local/bin/gh-actions-fastvpnrelay.
# Usage: deploy.sh <artifact_dir> <sha>
set -euo pipefail

ARTIFACT_DIR="${1:?missing artifact dir}"
SHA="${2:?missing sha}"
APP=/opt/fastvpnrelay
RELEASES="$APP/releases"
CURRENT="$APP/current"
CONF=/etc/fastvpnrelay

[[ "$SHA" =~ ^[0-9a-f]{7,40}$ ]] || { echo "invalid sha" >&2; exit 1; }
[[ -x "$ARTIFACT_DIR/fastvpnrelay" ]] || { echo "binary missing in artifact" >&2; exit 1; }

mkdir -p "$RELEASES" "$CONF"
if [[ -L "$CURRENT" ]]; then
    PREV=$(readlink -f "$CURRENT" 2>/dev/null || true)
else
    PREV=""
fi
NEW="$RELEASES/$SHA"
rm -rf "$NEW"
mkdir -p "$NEW"
install -m 0755 "$ARTIFACT_DIR/fastvpnrelay" "$NEW/fastvpnrelay"
if [[ -f "$ARTIFACT_DIR/fastvpnrelay.service" ]]; then
    install -m 0644 "$ARTIFACT_DIR/fastvpnrelay.service" /etc/systemd/system/fastvpnrelay.service
fi
if [[ ! -f "$CONF/config.toml" && -f "$ARTIFACT_DIR/fastvpnrelay.toml" ]]; then
    install -m 0644 "$ARTIFACT_DIR/fastvpnrelay.toml" "$CONF/config.toml"
fi

# Ensure secrets are never readable by anyone but root.
install -d -m 0700 "$CONF"
if [[ -f "$CONF/tokens.json" ]]; then chmod 0600 "$CONF/tokens.json"; fi
if [[ -f "$CONF/admin.token" ]]; then chmod 0600 "$CONF/admin.token"; fi

ln -sfn "$NEW" "$CURRENT.link"
mv -Tf "$CURRENT.link" "$CURRENT"
systemctl daemon-reload
systemctl enable fastvpnrelay.service >/dev/null 2>&1 || true
systemctl restart fastvpnrelay.service

HEALTH_OK=0
for _ in $(seq 1 25); do
    if curl -fsS --max-time 2 http://127.0.0.1:18900/health >/dev/null 2>&1; then
        HEALTH_OK=1
        break
    fi
    sleep 1
done
if [[ "$HEALTH_OK" -ne 1 ]]; then
    echo "health check failed; rolling back to ${PREV:-<none>}" >&2
    journalctl -u fastvpnrelay -n 15 --no-pager >&2 || true
    if [[ -n "$PREV" && -x "$PREV/fastvpnrelay" ]]; then
        ln -sfn "$PREV" "$CURRENT.link"
        mv -Tf "$CURRENT.link" "$CURRENT"
        systemctl restart fastvpnrelay.service
    fi
    exit 1
fi
echo "deployed $SHA (health ok)"

# Keep only the 5 most recent releases.
find "$RELEASES" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' \
    | sort -rn | tail -n +6 | cut -d' ' -f2- | xargs -r rm -rf
