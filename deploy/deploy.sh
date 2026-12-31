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
DB_DIR=/var/lib/fastvpnrelay
ENV_FILE="$CONF/app.env"

[[ "$SHA" =~ ^[0-9a-f]{7,40}$ ]] || { echo "invalid sha" >&2; exit 1; }
[[ -x "$ARTIFACT_DIR/fastvpnrelay" ]] || { echo "binary missing in artifact" >&2; exit 1; }

mkdir -p "$RELEASES" "$CONF" "$DB_DIR"
chmod 700 "$CONF" "$DB_DIR"
if [[ -L "$CURRENT" ]]; then
    PREV=$(readlink -f "$CURRENT" 2>/dev/null || true)
else
    PREV=""
fi

NEW="$RELEASES/$SHA"
rm -rf "$NEW"
mkdir -p "$NEW"
install -m 0755 "$ARTIFACT_DIR/fastvpnrelay" "$NEW/fastvpnrelay"
if [[ -d "$ARTIFACT_DIR/resources" ]]; then
    cp -r "$ARTIFACT_DIR/resources" "$NEW/resources"
fi
if [[ -d "$ARTIFACT_DIR/public" ]]; then
    cp -r "$ARTIFACT_DIR/public" "$NEW/public"
fi
if [[ -f "$ARTIFACT_DIR/fastvpnrelay.service" ]]; then
    install -m 0644 "$ARTIFACT_DIR/fastvpnrelay.service" /etc/systemd/system/fastvpnrelay.service
fi
if [[ ! -f "$CONF/config.toml" && -f "$ARTIFACT_DIR/fastvpnrelay.toml" ]]; then
    install -m 0644 "$ARTIFACT_DIR/fastvpnrelay.toml" "$CONF/config.toml"
fi
if [[ -d "$ARTIFACT_DIR/profiles" ]]; then
    mkdir -p "$CONF/profiles"
    cp -f "$ARTIFACT_DIR/profiles/"*.ovpn "$CONF/profiles/"
    chmod 0644 "$CONF/profiles/"*.ovpn
fi

if [[ ! -f "$ENV_FILE" ]]; then
    umask 077
    APP_KEY="$(openssl rand -base64 32 | tr -d '\n')"
    cat > "$ENV_FILE" <<EOF
APP_NAME="FastVPN Relay"
APP_ENV=production
APP_KEY=base64:${APP_KEY}
APP_DEBUG=false
APP_URL=https://relay.asepharyana.my.id
APP_TIMEZONE=UTC
DB_CONNECTION=sqlite
DATABASE_URL="sqlite:///var/lib/fastvpnrelay/relay.sqlite?mode=rwc&journal_mode=wal"
SESSION_DRIVER=database
EOF
    chmod 600 "$ENV_FILE"
fi

ln -sfn "$ENV_FILE" "$NEW/.env"
chmod 0600 "$CONF/tokens.json" "$CONF/admin.token" 2>/dev/null || true

(
  cd "$NEW"
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
  FASTVPNRELAY_CONFIG="$CONF/config.toml" ./fastvpnrelay migrate --force
)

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
