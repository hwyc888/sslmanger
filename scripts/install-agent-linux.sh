#!/usr/bin/env sh
set -eu

BIN_SOURCE="${1:-./sslguard-agent}"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/sslguard-agent"
SUDOERS_FILE="/etc/sudoers.d/sslguard-nginx"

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

if ! getent group sslguard >/dev/null 2>&1; then
  groupadd --system sslguard
fi
if ! id sslguard >/dev/null 2>&1; then
  useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin --gid sslguard sslguard
else
  usermod --gid sslguard sslguard
fi

install -d -m 0755 "$INSTALL_DIR"
install -d -o sslguard -g sslguard -m 0700 "$DATA_DIR"
install -d -o root -g sslguard -m 2770 /etc/sslguard /etc/sslguard/certs /etc/sslguard/backups
install -m 0755 "$BIN_SOURCE" "$INSTALL_DIR/sslguard-agent"
chown -R sslguard:sslguard "$DATA_DIR"
chown -R root:sslguard /etc/sslguard
chmod 0700 "$DATA_DIR"
chmod 2770 /etc/sslguard /etc/sslguard/certs /etc/sslguard/backups

cat > "$SUDOERS_FILE" <<'EOF'
Defaults:sslguard !requiretty
sslguard ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/bin/systemctl reload nginx
EOF
chmod 0440 "$SUDOERS_FILE"
visudo -cf "$SUDOERS_FILE" >/dev/null

echo "Agent installed as the unprivileged sslguard user."
echo "Only 'nginx -t' and 'systemctl reload nginx' are permitted through the sudoers allowlist."
echo "Enroll it as sslguard before enabling the systemd unit."
echo "Example: sudo -u sslguard $INSTALL_DIR/sslguard-agent enroll --server https://host:8443 --token TOKEN --name linux-agent --server-ca agent-ca.crt --data-dir $DATA_DIR"
