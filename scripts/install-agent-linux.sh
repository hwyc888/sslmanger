#!/usr/bin/env sh
set -eu

BIN_SOURCE="${1:-./sslguard-agent}"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/sslguard-agent"

if [ ! -f "$BIN_SOURCE" ]; then
  echo "Agent binary not found: $BIN_SOURCE" >&2
  exit 1
fi

install -d -m 0755 "$INSTALL_DIR"
install -d -m 0700 "$DATA_DIR" /etc/sslguard /etc/sslguard/certs /etc/sslguard/backups
install -m 0755 "$BIN_SOURCE" "$INSTALL_DIR/sslguard-agent"
chown -R root:root "$DATA_DIR" /etc/sslguard
chmod 0700 "$DATA_DIR" /etc/sslguard /etc/sslguard/certs /etc/sslguard/backups
echo "Agent installed. The Nginx deployment service runs as root with systemd filesystem restrictions."
echo "Enroll it before enabling the systemd unit."
echo "Example: $INSTALL_DIR/sslguard-agent enroll --server https://host:8443 --token TOKEN --name linux-agent --server-ca agent-ca.crt --data-dir $DATA_DIR"
