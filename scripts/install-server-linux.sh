#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN_SOURCE="${1:-./sslguard-server}"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/sslguard-server"
CONFIG_DIR="/etc/sslguard"
TLS_DIR="$CONFIG_DIR/server"
ENV_FILE="$CONFIG_DIR/server.env"
UNIT_FILE="/etc/systemd/system/sslguard-server.service"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this installer as root (sudo)." >&2
  exit 1
fi
if [ ! -f "$BIN_SOURCE" ]; then
  echo "Server binary not found: $BIN_SOURCE" >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd (systemctl) is required by this installer." >&2
  exit 1
fi
if [ -f "$SCRIPT_DIR/sslguard-server.service" ]; then
  UNIT_SOURCE="$SCRIPT_DIR/sslguard-server.service"
elif [ -f "$SCRIPT_DIR/../deployments/systemd/sslguard-server.service" ]; then
  UNIT_SOURCE="$SCRIPT_DIR/../deployments/systemd/sslguard-server.service"
else
  echo "Server systemd unit not found beside the package or in deployments/systemd." >&2
  exit 1
fi
if [ -f "$SCRIPT_DIR/sslguard-server.env.example" ]; then
  ENV_SOURCE="$SCRIPT_DIR/sslguard-server.env.example"
elif [ -f "$SCRIPT_DIR/../deployments/systemd/sslguard-server.env.example" ]; then
  ENV_SOURCE="$SCRIPT_DIR/../deployments/systemd/sslguard-server.env.example"
else
  echo "Server environment template not found beside the package or in deployments/systemd." >&2
  exit 1
fi

if ! getent group sslguard-server >/dev/null 2>&1; then
  groupadd --system sslguard-server
fi
if ! id sslguard-server >/dev/null 2>&1; then
  useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin --gid sslguard-server sslguard-server
else
  usermod --gid sslguard-server sslguard-server
fi

was_active=0
cleanup() {
  if [ "$was_active" -eq 1 ]; then
    systemctl start sslguard-server.service >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if systemctl is-active --quiet sslguard-server.service; then
  was_active=1
  systemctl stop sslguard-server.service
fi

install -d -m 0755 "$INSTALL_DIR"
install -d -o sslguard-server -g sslguard-server -m 0700 "$DATA_DIR"
chown -R sslguard-server:sslguard-server "$DATA_DIR"
chmod 0700 "$DATA_DIR"
if [ ! -d "$CONFIG_DIR" ]; then
  install -d -o root -g root -m 0755 "$CONFIG_DIR"
fi
install -d -o root -g sslguard-server -m 0750 "$TLS_DIR"
if [ ! -f "$ENV_FILE" ]; then
  install -o root -g sslguard-server -m 0640 "$ENV_SOURCE" "$ENV_FILE"
else
  chown root:sslguard-server "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
  if grep -Fqx 'SSLGUARD_LISTEN=127.0.0.1:8443' "$ENV_FILE"; then
    sed -i 's|^SSLGUARD_LISTEN=127\.0\.0\.1:8443$|SSLGUARD_LISTEN=0.0.0.0:8443|' "$ENV_FILE"
    if grep -Fqx 'SSLGUARD_SERVER_NAMES=localhost' "$ENV_FILE" ||
      grep -Fqx 'SSLGUARD_SERVER_NAMES=localhost,127.0.0.1' "$ENV_FILE"; then
      sed -i 's|^SSLGUARD_SERVER_NAMES=.*$|SSLGUARD_SERVER_NAMES=|' "$ENV_FILE"
    fi
    echo "Migrated the default loopback listener to 0.0.0.0:8443 and enabled local interface SAN discovery."
  fi
fi

install -m 0755 "$BIN_SOURCE" "$INSTALL_DIR/sslguard-server.new"
mv -f "$INSTALL_DIR/sslguard-server.new" "$INSTALL_DIR/sslguard-server"
install -o root -g root -m 0644 "$UNIT_SOURCE" "$UNIT_FILE"
systemctl daemon-reload

if [ "$was_active" -eq 1 ]; then
  systemctl start sslguard-server.service
  was_active=0
  echo "Server binary and systemd unit upgraded; the previously running service was restarted."
else
  echo "Server binary and systemd unit installed. Existing service state was preserved."
fi
trap - EXIT

echo "Review server settings in $ENV_FILE before first start."
echo "The HTTPS listener defaults to 0.0.0.0:8443; restrict inbound TCP 8443 to trusted management networks."
echo "For production browser access, configure the intended server names and a trusted TLS certificate/key."
echo "The TLS key must be readable by group sslguard-server; use root:sslguard-server and mode 0640."
echo "Enable and start after configuration:"
echo "  sudo systemctl enable --now sslguard-server"
echo "The bootstrap administrator token is created in $DATA_DIR/admin.token on first start."
