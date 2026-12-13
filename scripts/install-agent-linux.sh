#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN_SOURCE="${1:-./sslguard-agent}"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/sslguard-agent"
SUDOERS_FILE="/etc/sudoers.d/sslguard-nginx"
UNIT_FILE="/etc/systemd/system/sslguard-agent.service"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this installer as root (sudo)." >&2
  exit 1
fi
if [ ! -f "$BIN_SOURCE" ]; then
  echo "Agent binary not found: $BIN_SOURCE" >&2
  exit 1
fi
if ! command -v visudo >/dev/null 2>&1; then
  echo "The sudo package (visudo) is required for the restricted Nginx command allowlist." >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd (systemctl) is required by this installer." >&2
  exit 1
fi
if [ -f "$SCRIPT_DIR/sslguard-agent.service" ]; then
  UNIT_SOURCE="$SCRIPT_DIR/sslguard-agent.service"
elif [ -f "$SCRIPT_DIR/../deployments/systemd/sslguard-agent.service" ]; then
  UNIT_SOURCE="$SCRIPT_DIR/../deployments/systemd/sslguard-agent.service"
else
  echo "Agent systemd unit not found beside the package or in deployments/systemd." >&2
  exit 1
fi

if ! getent group sslguard >/dev/null 2>&1; then
  groupadd --system sslguard
fi
if ! id sslguard >/dev/null 2>&1; then
  useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin --gid sslguard sslguard
else
  usermod --gid sslguard sslguard
fi

sudoers_tmp=$(mktemp)
was_active=0
if systemctl is-active --quiet sslguard-agent.service; then
  was_active=1
  systemctl stop sslguard-agent.service
fi
cleanup() {
  rm -f "$sudoers_tmp"
  if [ "$was_active" -eq 1 ]; then
    systemctl start sslguard-agent.service >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

install -d -m 0755 "$INSTALL_DIR"
install -d -o sslguard -g sslguard -m 0700 "$DATA_DIR"
install -d -o root -g sslguard -m 2770 /etc/sslguard /etc/sslguard/certs /etc/sslguard/backups
install -m 0755 "$BIN_SOURCE" "$INSTALL_DIR/sslguard-agent.new"
mv -f "$INSTALL_DIR/sslguard-agent.new" "$INSTALL_DIR/sslguard-agent"
chown -R sslguard:sslguard "$DATA_DIR"
chown -R root:sslguard /etc/sslguard
chmod 0700 "$DATA_DIR"
chmod 2770 /etc/sslguard /etc/sslguard/certs /etc/sslguard/backups

cat > "$sudoers_tmp" <<'EOF'
Defaults:sslguard !requiretty
sslguard ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/bin/systemctl reload nginx
EOF
chmod 0440 "$sudoers_tmp"
visudo -cf "$sudoers_tmp" >/dev/null
install -o root -g root -m 0440 "$sudoers_tmp" "$SUDOERS_FILE"
install -o root -g root -m 0644 "$UNIT_SOURCE" "$UNIT_FILE"
systemctl daemon-reload

if [ "$was_active" -eq 1 ]; then
  systemctl start sslguard-agent.service
  was_active=0
  echo "Agent binary and systemd unit upgraded; the previously running service was restarted."
else
  echo "Agent binary and systemd unit installed. Existing service state was preserved."
fi
trap - EXIT HUP INT TERM
rm -f "$sudoers_tmp"

echo "Agent runs as the unprivileged sslguard user."
echo "Only 'nginx -t' and 'systemctl reload nginx' are permitted through the sudoers allowlist."
echo "Enroll it before enabling the service:"
echo "  sudo -u sslguard $INSTALL_DIR/sslguard-agent enroll --server https://host:8443 --token TOKEN --name linux-agent --server-ca agent-ca.crt --data-dir $DATA_DIR"
echo "After enrollment, enable and start it with:"
echo "  sudo systemctl enable --now sslguard-agent"
