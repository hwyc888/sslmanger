#!/usr/bin/env sh
set -eu

PURGE_DATA=0
if [ "${1:-}" = "--purge-data" ]; then
  PURGE_DATA=1
elif [ "$#" -gt 0 ]; then
  echo "Usage: $0 [--purge-data]" >&2
  exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Run this uninstaller as root (sudo)." >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd (systemctl) is required by this uninstaller." >&2
  exit 1
fi

systemctl disable --now sslguard-server.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/sslguard-server.service
rm -f /usr/local/bin/sslguard-server /usr/local/bin/sslguard-server.new
systemctl daemon-reload
systemctl reset-failed sslguard-server.service >/dev/null 2>&1 || true

if [ "$PURGE_DATA" -eq 1 ]; then
  rm -rf /var/lib/sslguard-server
  rm -f /etc/sslguard/server.env
  rm -rf /etc/sslguard/server
  echo "Server data, environment settings, and server TLS files were purged."
else
  echo "Server data, environment settings, and TLS files were preserved."
  echo "They remain in /var/lib/sslguard-server and /etc/sslguard."
  echo "Use --purge-data only when you intentionally want to delete the Vault, CA keys, database, and admin token."
fi
echo "SSLGuard server service, systemd unit, and binary removed."
echo "The sslguard-server system user and group were preserved for safe reinstallation."
