#!/usr/bin/env sh
set -eu

UPDATER_SOURCE="${1:-./sslguard-agent-updater}"
SERVICE="sslguard-agent-updater-smoke.service"
UNIT_FILE="/etc/systemd/system/$SERVICE"
SERVICE_USER="sslguard-smoke-$(date +%s)-$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this acceptance test as root (sudo)." >&2
  exit 1
fi
if [ ! -f "$UPDATER_SOURCE" ]; then
  echo "Agent updater binary not found: $UPDATER_SOURCE" >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1 || ! systemctl show --property=Version >/dev/null 2>&1; then
  echo "A running systemd system manager is required." >&2
  exit 1
fi
if systemctl cat "$SERVICE" >/dev/null 2>&1 || [ -e "$UNIT_FILE" ]; then
  echo "The Agent updater smoke service already exists; refusing to alter it." >&2
  exit 1
fi
if id "$SERVICE_USER" >/dev/null 2>&1; then
  echo "The temporary Agent service account already exists; refusing to reuse it." >&2
  exit 1
fi

TEST_ROOT=$(mktemp -d /opt/sslguard-agent-updater-smoke.XXXXXX)
DATA_DIR="$TEST_ROOT/Agent"
BIN_DIR="$DATA_DIR/bin"
UPDATES_DIR="$DATA_DIR/updates"
AGENT="$BIN_DIR/sslguard-agent"
UPDATER="$BIN_DIR/sslguard-agent-updater"

cleanup() {
  systemctl stop "$SERVICE" >/dev/null 2>&1 || true
  systemctl disable "$SERVICE" >/dev/null 2>&1 || true
  rm -f "$UNIT_FILE"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed "$SERVICE" >/dev/null 2>&1 || true
  userdel "$SERVICE_USER" >/dev/null 2>&1 || true
  rm -rf "$TEST_ROOT"
}
trap cleanup EXIT HUP INT TERM

useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
chown "$SERVICE_USER:$SERVICE_USER" "$TEST_ROOT"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0700 "$DATA_DIR" "$UPDATES_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0755 "$BIN_DIR"
install -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0755 "$UPDATER_SOURCE" "$UPDATER"

cat > "$AGENT" <<'EOF'
#!/usr/bin/env sh
if [ "${1:-}" = "version" ]; then
  echo "SSLGuard Agent 0.8.0 (smoke-new)"
  exit 0
fi
exit 1
EOF
chmod 0755 "$AGENT"
chown "$SERVICE_USER:$SERVICE_USER" "$AGENT"

cat > "$UPDATES_DIR/previous-agent" <<'EOF'
#!/usr/bin/env sh
if [ "${1:-}" = "version" ]; then
  echo "SSLGuard Agent 0.7.0 (smoke-previous)"
  exit 0
fi
exec sleep 300
EOF
chmod 0755 "$UPDATES_DIR/previous-agent"
chown "$SERVICE_USER:$SERVICE_USER" "$UPDATES_DIR/previous-agent"

printf '%s\n' '{"version":"0.8.0","attempts":0}' > "$UPDATES_DIR/state.json"
chown "$SERVICE_USER:$SERVICE_USER" "$UPDATES_DIR/state.json"
chmod 0600 "$UPDATES_DIR/state.json"

cat > "$UNIT_FILE" <<EOF
[Unit]
Description=SSLGuard Agent updater systemd rollback smoke test
After=network.target
StartLimitIntervalSec=30
StartLimitBurst=10

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStartPre=$UPDATER prepare
ExecStart=$AGENT run --config $DATA_DIR/agent.json
Restart=on-failure
RestartSec=1

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$UNIT_FILE"
systemctl daemon-reload
systemctl reset-failed "$SERVICE" >/dev/null 2>&1 || true
systemctl start --no-block "$SERVICE"

attempt=0
while [ "$attempt" -lt 30 ]; do
  if systemctl is-active --quiet "$SERVICE" &&
    "$AGENT" version 2>/dev/null | grep -F 'SSLGuard Agent 0.7.0' >/dev/null; then
    break
  fi
  attempt=$((attempt + 1))
  sleep 1
done

if ! systemctl is-active --quiet "$SERVICE"; then
  systemctl status "$SERVICE" --no-pager || true
  journalctl -u "$SERVICE" -n 80 --no-pager || true
  echo "Agent updater smoke service did not recover to active state." >&2
  exit 1
fi

version_output=$("$AGENT" version)
case "$version_output" in
  "SSLGuard Agent 0.7.0 "*) ;;
  *)
    systemctl status "$SERVICE" --no-pager || true
    journalctl -u "$SERVICE" -n 80 --no-pager || true
    echo "Systemd did not restore the previous Agent binary: $version_output" >&2
    exit 1
    ;;
esac

for path in "$UPDATES_DIR/state.json" "$UPDATES_DIR/previous-agent"; do
  if [ -e "$path" ]; then
    echo "Updater rollback left stale state: $path" >&2
    exit 1
  fi
done

if [ ! -x "$UPDATER" ] || [ ! -x "$AGENT" ]; then
  echo "Updater rollback changed executable permissions." >&2
  exit 1
fi

systemctl stop "$SERVICE"
if systemctl is-active --quiet "$SERVICE"; then
  echo "Agent updater smoke service did not stop cleanly." >&2
  exit 1
fi

trap - EXIT HUP INT TERM
cleanup
echo "Linux systemd Agent updater smoke test passed: failed first start restored the previous binary and recovered the service."
