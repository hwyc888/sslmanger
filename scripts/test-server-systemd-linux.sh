#!/usr/bin/env sh
set -eu

BIN_SOURCE="${1:-./sslguard-server}"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INSTALL_SCRIPT="$SCRIPT_DIR/install-server-linux.sh"
UNINSTALL_SCRIPT="$SCRIPT_DIR/uninstall-server-linux.sh"
SERVICE="sslguard-server.service"
DATA_DIR="/var/lib/sslguard-server"
ENV_FILE="/etc/sslguard/server.env"
PORT=18443
MARKER="$DATA_DIR/upgrade-preservation-marker.txt"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this acceptance test as root (sudo)." >&2
  exit 1
fi
if [ ! -f "$BIN_SOURCE" ]; then
  echo "Server binary not found: $BIN_SOURCE" >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1 || ! systemctl show --property=Version >/dev/null 2>&1; then
  echo "A running systemd system manager is required." >&2
  exit 1
fi
if systemctl cat "$SERVICE" >/dev/null 2>&1 ||
  [ -e "$DATA_DIR" ] || [ -e "$ENV_FILE" ] || [ -e /etc/sslguard/server ] ||
  [ -e /usr/local/bin/sslguard-server ]; then
  echo "Existing SSLGuard Server service or state detected; refusing to alter it." >&2
  exit 1
fi

cleanup() {
  sh "$UNINSTALL_SCRIPT" --purge-data >/dev/null 2>&1 || true
}
trap cleanup EXIT HUP INT TERM

sh "$INSTALL_SCRIPT" "$BIN_SOURCE"
if ! grep -Fqx 'SSLGUARD_LISTEN=0.0.0.0:8443' "$ENV_FILE"; then
  echo "Fresh Linux installation did not default to 0.0.0.0:8443." >&2
  exit 1
fi
if ! grep -Fqx 'SSLGUARD_SERVER_NAMES=' "$ENV_FILE"; then
  echo "Fresh Linux installation did not enable automatic local TLS SAN discovery." >&2
  exit 1
fi
# Simulate an existing installation with the previous loopback-only defaults.
sed -i 's|^SSLGUARD_LISTEN=.*|SSLGUARD_LISTEN=127.0.0.1:8443|' "$ENV_FILE"
sed -i 's|^SSLGUARD_SERVER_NAMES=.*|SSLGUARD_SERVER_NAMES=localhost|' "$ENV_FILE"
sh "$INSTALL_SCRIPT" "$BIN_SOURCE"
if ! grep -Fqx 'SSLGUARD_LISTEN=0.0.0.0:8443' "$ENV_FILE"; then
  echo "Installer did not migrate the default loopback listener." >&2
  exit 1
fi
if ! grep -Fqx 'SSLGUARD_SERVER_NAMES=' "$ENV_FILE"; then
  echo "Installer did not enable automatic local TLS SAN discovery." >&2
  exit 1
fi
sed -i "s|^SSLGUARD_LISTEN=.*|SSLGUARD_LISTEN=0.0.0.0:$PORT|" "$ENV_FILE"
sed -i 's|^SSLGUARD_HTTP01_PORT=.*|SSLGUARD_HTTP01_PORT=18080|' "$ENV_FILE"
systemctl daemon-reload
systemctl enable --now "$SERVICE"

wait_for_health() {
  attempt=0
  while [ "$attempt" -lt 30 ]; do
    if systemctl is-active --quiet "$SERVICE" &&
      curl --fail --silent --show-error --insecure --max-time 2 "https://127.0.0.1:$PORT/healthz" 2>/dev/null | grep -F '"status":"ok"' >/dev/null; then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  systemctl status "$SERVICE" --no-pager || true
  journalctl -u "$SERVICE" -n 80 --no-pager || true
  echo "SSLGuard Server did not become healthy on port $PORT." >&2
  return 1
}

wait_for_health
if ! ss -lnt | awk -v expected="0.0.0.0:$PORT" '$4 == expected { found = 1 } END { exit !found }'; then
  echo "SSLGuard Server is not listening on 0.0.0.0:$PORT." >&2
  ss -lnt || true
  exit 1
fi
systemctl is-enabled --quiet "$SERVICE"
printf '%s\n' 'preserve-this-data' > "$MARKER"

# Upgrade an active service and verify the data directory is unchanged.
sh "$INSTALL_SCRIPT" "$BIN_SOURCE"
wait_for_health
if [ ! -f "$MARKER" ]; then
  echo "Active-service upgrade did not preserve server data." >&2
  exit 1
fi

# An upgrade must not start a service that was already stopped.
systemctl stop "$SERVICE"
if systemctl is-active --quiet "$SERVICE"; then
  echo "Service did not stop before inactive-upgrade test." >&2
  exit 1
fi
sh "$INSTALL_SCRIPT" "$BIN_SOURCE"
if systemctl is-active --quiet "$SERVICE"; then
  echo "Upgrade unexpectedly started a previously stopped service." >&2
  exit 1
fi
systemctl start "$SERVICE"
wait_for_health

# Default uninstall removes service files but preserves data and settings.
sh "$UNINSTALL_SCRIPT"
if systemctl cat "$SERVICE" >/dev/null 2>&1; then
  echo "Default uninstall left the systemd unit installed." >&2
  exit 1
fi
if [ ! -f "$MARKER" ] || [ ! -f "$ENV_FILE" ]; then
  echo "Default uninstall did not preserve server data and environment settings." >&2
  exit 1
fi
if [ -e /usr/local/bin/sslguard-server ]; then
  echo "Default uninstall left the server binary installed." >&2
  exit 1
fi

# Reinstall against the preserved state, then explicitly purge it.
sh "$INSTALL_SCRIPT" "$BIN_SOURCE"
systemctl enable --now "$SERVICE"
wait_for_health
sh "$UNINSTALL_SCRIPT" --purge-data
if [ -e "$DATA_DIR" ] || [ -e "$ENV_FILE" ] || [ -e /etc/sslguard/server ]; then
  echo "Explicit purge did not remove the selected server state." >&2
  exit 1
fi
if ! id sslguard-server >/dev/null 2>&1 || ! getent group sslguard-server >/dev/null 2>&1; then
  echo "Uninstall unexpectedly removed the dedicated service identity." >&2
  exit 1
fi

trap - EXIT HUP INT TERM
echo "Linux systemd install, HTTPS health, active/inactive upgrade, uninstall preservation, reinstall, and explicit purge acceptance passed."
