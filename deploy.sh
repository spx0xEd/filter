#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
SSH_TARGET="${SSH_TARGET:-filter}"
SSH_CONFIG="${SSH_CONFIG:-${HOME}/.ssh/config}"
SSH_OPTS=(-F "$SSH_CONFIG" -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3)
REMOTE_APP_DIR="${REMOTE_APP_DIR:-/opt/filter}"
SERVICE_NAME="${SERVICE_NAME:-filter-app}"
SERVICE_RUN_USER="${SERVICE_RUN_USER:-filter}"
ENV_FILE="${ENV_FILE:-.env}"
PORT="${PORT:-8080}"
BINARY="${BINARY:-app}"
[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT > 0 && PORT < 65536 )) || { echo 'Invalid PORT' >&2; exit 1; }
[[ "$SERVICE_NAME" =~ ^[a-zA-Z0-9_-]+$ && "$SERVICE_RUN_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || exit 1
[[ "$REMOTE_APP_DIR" =~ ^/[a-zA-Z0-9/_-]+$ && "$REMOTE_APP_DIR" != / ]] || exit 1
[[ -f "$ENV_FILE" ]] || { echo "Missing environment file: $ENV_FILE" >&2; exit 1; }
echo "Building ${BINARY} locally..."
make server BINARY="$BINARY"

REMOTE_TMP="$(ssh "${SSH_OPTS[@]}" "$SSH_TARGET" 'mktemp -d /tmp/filter-deploy.XXXXXXXX')"
cleanup() {
  ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "rm -rf -- '$REMOTE_TMP'" >/dev/null 2>&1 || true
}
trap cleanup EXIT
echo 'Uploading application and environment...'
ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "cat > '$REMOTE_TMP/app' && chmod 755 '$REMOTE_TMP/app'" < "$BINARY"
ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "cat > '$REMOTE_TMP/app.env'" < "$ENV_FILE"
printf -v REMOTE_COMMAND 'APP_DIR=%q STAGE=%q SERVICE=%q RUN_USER=%q PORT=%q bash -se' \
  "$REMOTE_APP_DIR" "$REMOTE_TMP" "$SERVICE_NAME" "$SERVICE_RUN_USER" "$PORT"
ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "$REMOTE_COMMAND" <<'REMOTE_SCRIPT'
set -euo pipefail
if [[ "$(id -u)" != 0 ]]; then
  exec sudo -n env APP_DIR="$APP_DIR" STAGE="$STAGE" SERVICE="$SERVICE" RUN_USER="$RUN_USER" PORT="$PORT" bash -se
fi
command -v curl >/dev/null || { echo 'curl is required on the server' >&2; exit 1; }
cd "$STAGE"
# Validate configuration and SQLite before replacing the installed application.
systemd-run --quiet --wait --pipe --collect --unit="${SERVICE}-check" \
  -p "WorkingDirectory=$STAGE" -p "EnvironmentFile=$STAGE/app.env" \
  /usr/bin/env DATABASE_PATH=:memory: /bin/bash -c './app -port 18080 & pid=$!; trap "kill $pid; wait $pid" EXIT; for i in {1..30}; do kill -0 "$pid" || exit 1; if curl -fsS http://127.0.0.1:18080/admin -o /dev/null; then exit 0; fi; sleep 1; done; exit 1'
id "$RUN_USER" >/dev/null 2>&1 || useradd --system --home-dir "$APP_DIR" --shell /sbin/nologin "$RUN_USER"
RUN_GROUP="$(id -gn "$RUN_USER")"
install -d -o "$RUN_USER" -g "$RUN_GROUP" -m 0750 "$APP_DIR"
install -o root -g root -m 0755 app "$APP_DIR/app.new"
install -o root -g "$RUN_GROUP" -m 0640 app.env "$APP_DIR/app.env"
mv -f "$APP_DIR/app.new" "$APP_DIR/app"
cat > "/etc/systemd/system/${SERVICE}.service" <<UNIT
[Unit]
Description=Central authorization filter
After=network.target

[Service]
Type=simple
User=$RUN_USER
Group=$RUN_GROUP
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/app.env
ExecStart=$APP_DIR/app -port $PORT
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable "$SERVICE.service"
systemctl restart "$SERVICE.service"
for i in {1..30}; do
  if systemctl is-active --quiet "$SERVICE.service" && curl -fsS "http://127.0.0.1:$PORT/admin" -o /dev/null; then
    systemctl --no-pager --full status "$SERVICE.service"
    exit 0
  fi
  sleep 1
done
journalctl -u "$SERVICE.service" -n 50 --no-pager
exit 1
REMOTE_SCRIPT
printf '\nDeployed %s on %s (%s), port %s\n' "$SERVICE_NAME" "$SSH_TARGET" "$REMOTE_APP_DIR" "$PORT"
