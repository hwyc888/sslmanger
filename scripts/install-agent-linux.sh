#!/usr/bin/env sh
set -eu

BIN_SOURCE="${1:-./sslguard-agent}"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/sslguard-agent"

if [ ! -f "$BIN_SOURCE" ]; then
  echo "Agent binary not found: $BIN_SOURCE" >&2
  exit 1
fi

install -d -m 0750 "$INSTALL_DIR" "$DATA_DIR"
install -m 0755 "$BIN_SOURCE" "$INSTALL_DIR/sslguard-agent"
if ! id sslguard >/dev/null 2>&1; then
  useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin sslguard
fi
chown -R sslguard:sslguard "$DATA_DIR"
echo "Agent installed. Enroll it before enabling the systemd unit."
echo "Example: $INSTALL_DIR/sslguard-agent enroll --server https://host:8443 --token TOKEN --name linux-agent --server-ca agent-ca.crt --data-dir $DATA_DIR"
