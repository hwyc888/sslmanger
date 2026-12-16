#!/usr/bin/env sh
set -eu

PACKAGE_DIR=${1:-}
if [ "$(id -u)" -ne 0 ]; then
  echo "Run this acceptance test as root." >&2
  exit 1
fi
if [ -z "$PACKAGE_DIR" ] || [ ! -x "$PACKAGE_DIR/sslguard-agent" ] ||
  [ ! -x "$PACKAGE_DIR/sslguard-agent-updater" ] ||
  [ ! -f "$PACKAGE_DIR/sslguard-agent.service" ] ||
  [ ! -x "$PACKAGE_DIR/install-agent-linux.sh" ] ||
  [ ! -x "$PACKAGE_DIR/uninstall-agent-linux.sh" ]; then
  echo "A complete Linux Agent package directory is required." >&2
  exit 1
fi

DATA_DIR=/var/lib/sslguard-agent
CERT_DIR=/etc/sslguard/certs
UNIT_FILE=/etc/systemd/system/sslguard-agent.service
SUDOERS_FILE=/etc/sudoers.d/sslguard-nginx
INSTALL_LINK=/usr/local/bin/sslguard-agent

# This test touches system-wide installation paths. Refuse to run on a host
# that already has an Agent installation or account.
for path in "$DATA_DIR" /etc/sslguard "$UNIT_FILE" "$SUDOERS_FILE" "$INSTALL_LINK"; do
  if [ -e "$path" ] || [ -L "$path" ]; then
    echo "Refusing to overwrite existing SSLGuard path: $path" >&2
    exit 1
  fi
done
if id sslguard >/dev/null 2>&1 || getent group sslguard >/dev/null 2>&1; then
  echo "Refusing to reuse an existing sslguard account or group." >&2
  exit 1
fi

created=0
cleanup() {
  if [ "$created" -eq 1 ]; then
    systemctl disable --now sslguard-agent.service >/dev/null 2>&1 || true
    rm -f "$UNIT_FILE" "$INSTALL_LINK" "$SUDOERS_FILE"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "$DATA_DIR" /etc/sslguard
    userdel sslguard >/dev/null 2>&1 || true
    groupdel sslguard >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT HUP INT TERM

created=1
sh "$PACKAGE_DIR/install-agent-linux.sh" --skip-enrollment "$PACKAGE_DIR/sslguard-agent"

if [ ! -L "$INSTALL_LINK" ] || [ ! -x "$DATA_DIR/bin/sslguard-agent" ] ||
  [ ! -x "$DATA_DIR/bin/sslguard-agent-updater" ] || [ ! -f "$UNIT_FILE" ]; then
  echo "First installation did not create the expected binaries, symlink, and systemd unit." >&2
  exit 1
fi
if [ "$(stat -c '%a' "$DATA_DIR")" != "700" ] ||
  [ "$(stat -c '%U:%G' "$DATA_DIR")" != "sslguard:sslguard" ]; then
  echo "Agent data directory ownership or permissions are incorrect." >&2
  exit 1
fi

# Model an enrolled identity and deployed certificate data. A repeat install
# must not replace either item, and uninstall must deliberately preserve them.
printf '%s\n' '{"agent_id":"installer-smoke-identity"}' > "$DATA_DIR/agent.json"
chown sslguard:sslguard "$DATA_DIR/agent.json"
chmod 0600 "$DATA_DIR/agent.json"
printf '%s\n' 'installer-smoke-certificate-data' > "$CERT_DIR/preserved.crt"
chown root:sslguard "$CERT_DIR/preserved.crt"
chmod 0640 "$CERT_DIR/preserved.crt"

sh "$PACKAGE_DIR/install-agent-linux.sh" --skip-enrollment "$PACKAGE_DIR/sslguard-agent"
grep -F '"agent_id":"installer-smoke-identity"' "$DATA_DIR/agent.json" >/dev/null
grep -F 'installer-smoke-certificate-data' "$CERT_DIR/preserved.crt" >/dev/null
if [ ! -L "$INSTALL_LINK" ] || [ ! -f "$UNIT_FILE" ]; then
  echo "Repeated installation removed required Agent files." >&2
  exit 1
fi

sh "$PACKAGE_DIR/uninstall-agent-linux.sh"
if [ -e "$UNIT_FILE" ] || [ -e "$INSTALL_LINK" ] || [ -e "$DATA_DIR/bin/sslguard-agent" ]; then
  echo "Uninstall left the Agent service or executable installed." >&2
  exit 1
fi
grep -F '"agent_id":"installer-smoke-identity"' "$DATA_DIR/agent.json" >/dev/null
grep -F 'installer-smoke-certificate-data' "$CERT_DIR/preserved.crt" >/dev/null
id sslguard >/dev/null 2>&1
getent group sslguard >/dev/null 2>&1

echo "Linux Agent installer lifecycle smoke test passed: install, repeat install, identity/certificate preservation, and uninstall."
