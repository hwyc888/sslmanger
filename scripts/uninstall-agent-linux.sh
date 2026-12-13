#!/usr/bin/env sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this uninstaller as root (sudo)." >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now sslguard-agent.service >/dev/null 2>&1 || true
fi
rm -f /etc/systemd/system/sslguard-agent.service
rm -f /usr/local/bin/sslguard-agent /usr/local/bin/sslguard-agent.new
rm -rf /var/lib/sslguard-agent/bin /var/lib/sslguard-agent/updates
rm -f /etc/sudoers.d/sslguard-nginx
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl reset-failed sslguard-agent.service >/dev/null 2>&1 || true
fi

echo "SSLGuard Agent service, binary, and Nginx sudoers allowlist removed."
echo "Agent identity and data were preserved in /var/lib/sslguard-agent."
echo "Certificate and backup files were preserved in /etc/sslguard."
echo "The sslguard system user and group were preserved for safe reinstallation."
