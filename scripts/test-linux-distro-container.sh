#!/bin/sh
set -eu

MODE=installer
if [ "${1:-}" = "--binary-only" ]; then
  MODE=binary-only
  shift
fi
PACKAGE_DIR=${1:-/package}
DATA_DIR=/var/lib/sslguard-agent
DATA_BIN_DIR="$DATA_DIR/bin"
STUB_DIR=$(mktemp -d /tmp/sslguard-distro-smoke.XXXXXX)
SYSTEMCTL_LOG="$STUB_DIR/systemctl.log"
export SSLGUARD_TEST_SYSTEMCTL_LOG="$SYSTEMCTL_LOG"

cleanup() {
  rm -rf "$STUB_DIR"
}
trap cleanup EXIT HUP INT TERM

if [ "$(id -u)" -ne 0 ]; then
  echo "This isolated container acceptance test must run as root." >&2
  exit 1
fi
if [ ! -r /etc/os-release ]; then
  echo "The test image must provide /etc/os-release." >&2
  exit 1
fi

for required in groupadd useradd usermod getent install chown chmod ln mktemp id stat grep sha256sum; do
  if ! command -v "$required" >/dev/null 2>&1; then
    echo "The base image is missing required system command: $required" >&2
    exit 1
  fi
done
if ! command -v runuser >/dev/null 2>&1 && ! command -v su >/dev/null 2>&1; then
  echo "The base image must provide runuser or su." >&2
  exit 1
fi

for file in sslguard-agent sslguard-agent-updater install-agent-linux.sh sslguard-agent.service sslguard-server install-server-linux.sh sslguard-server.service sslguard-server.env.example; do
  if [ ! -s "$PACKAGE_DIR/$file" ]; then
    echo "Linux AMD64 package is missing $file." >&2
    exit 1
  fi
done

if [ "$MODE" = "binary-only" ]; then
  echo "Testing Linux Server and Agent binaries in the minimal distribution image:"
  cat /etc/os-release
  echo "Architecture: $(uname -m)"
  AGENT_VERSION=$("$PACKAGE_DIR/sslguard-agent" version)
  SERVER_VERSION=$("$PACKAGE_DIR/sslguard-server" --version)
  case "$AGENT_VERSION" in "SSLGuard Agent "*) ;; *) echo "Agent binary failed to execute." >&2; exit 1 ;; esac
  case "$SERVER_VERSION" in "SSLGuard Server "*) ;; *) echo "Server binary failed to execute." >&2; exit 1 ;; esac
  if [ ! -x "$PACKAGE_DIR/sslguard-agent-updater" ]; then
    echo "Agent updater binary is not executable." >&2
    exit 1
  fi
  echo "PASS: openEuler Server, Agent and updater binaries execute in the official minimal container."
  echo "NOTE: this minimal image omits account-management tools; full installer/systemd acceptance requires a complete openEuler host."
  exit 0
fi

cat > "$STUB_DIR/systemctl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$SSLGUARD_TEST_SYSTEMCTL_LOG"
case "${1:-}" in
  show)
    printf 'Version=container-smoke\n'
    exit 0
    ;;
  is-active)
    exit 3
    ;;
  daemon-reload)
    exit 0
    ;;
  *)
    echo "Unexpected systemctl operation in isolated installer test: $*" >&2
    exit 1
    ;;
esac
EOF
chmod 0755 "$STUB_DIR/systemctl"

OS_ID=$(sed -n 's/^ID=//p' /etc/os-release | head -n 1 | tr -d '"')
OS_NAME=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | head -n 1 | sed 's/^"//; s/"$//')
MACHINE=$(uname -m)
echo "Testing Linux Agent installer on: ${OS_NAME:-unknown} (${OS_ID:-unknown}), $MACHINE"

AGENT_VERSION=$("$PACKAGE_DIR/sslguard-agent" version)
case "$AGENT_VERSION" in
  "SSLGuard Agent "*) ;;
  *)
    echo "Agent binary cannot execute on this container architecture: $AGENT_VERSION" >&2
    exit 1
    ;;
esac

PATH="$STUB_DIR:$PATH"
export PATH
sh "$PACKAGE_DIR/install-agent-linux.sh" --skip-enrollment "$PACKAGE_DIR/sslguard-agent"

if ! id sslguard >/dev/null 2>&1 || ! getent group sslguard >/dev/null 2>&1; then
  echo "Installer did not create the restricted sslguard account and group." >&2
  exit 1
fi
if [ "$(stat -c '%a' "$DATA_DIR")" != "700" ]; then
  echo "Agent identity directory permissions are not 0700." >&2
  exit 1
fi
if [ "$(stat -c '%U:%G' "$DATA_DIR")" != "sslguard:sslguard" ]; then
  echo "Agent identity directory has incorrect ownership." >&2
  exit 1
fi
if [ ! -x "$DATA_BIN_DIR/sslguard-agent" ] || [ ! -x "$DATA_BIN_DIR/sslguard-agent-updater" ]; then
  echo "Agent or updater binary was not installed as executable." >&2
  exit 1
fi
if [ ! -L /usr/local/bin/sslguard-agent ]; then
  echo "Compatibility symlink /usr/local/bin/sslguard-agent was not installed." >&2
  exit 1
fi
if ! grep -F 'User=sslguard' /etc/systemd/system/sslguard-agent.service >/dev/null ||
   ! grep -F 'Group=sslguard' /etc/systemd/system/sslguard-agent.service >/dev/null ||
   ! grep -F 'ProtectSystem=strict' /etc/systemd/system/sslguard-agent.service >/dev/null; then
  echo "Installed systemd unit is missing the expected service identity or sandboxing." >&2
  exit 1
fi

if command -v runuser >/dev/null 2>&1; then
  INSTALLED_VERSION=$(runuser -u sslguard -- "$DATA_BIN_DIR/sslguard-agent" version)
else
  INSTALLED_VERSION=$(su -s /bin/sh -c 'exec "$@"' sslguard sh "$DATA_BIN_DIR/sslguard-agent" version)
fi
if [ "$INSTALLED_VERSION" != "$AGENT_VERSION" ]; then
  echo "Installed Agent version does not match the release package." >&2
  exit 1
fi

# A second installation must preserve an existing Agent identity/configuration.
printf '%s\n' '{"agentId":"container-smoke-preserve-me"}' > "$DATA_DIR/agent.json"
chown sslguard:sslguard "$DATA_DIR/agent.json"
chmod 0600 "$DATA_DIR/agent.json"
CONFIG_BEFORE=$(sha256sum "$DATA_DIR/agent.json")
sh "$PACKAGE_DIR/install-agent-linux.sh" --skip-enrollment "$PACKAGE_DIR/sslguard-agent"
CONFIG_AFTER=$(sha256sum "$DATA_DIR/agent.json")
if [ "$CONFIG_BEFORE" != "$CONFIG_AFTER" ]; then
  echo "Re-running the installer changed the existing Agent configuration." >&2
  exit 1
fi

set -- "$DATA_DIR"/.enrollment-token.*
if [ -e "$1" ]; then
  echo "A temporary enrollment token file was left behind." >&2
  exit 1
fi
if ! grep -F 'daemon-reload' "$SYSTEMCTL_LOG" >/dev/null; then
  echo "Installer did not reload the systemd unit configuration." >&2
  exit 1
fi
if grep -E '(^| )(enable|start)( |$)' "$SYSTEMCTL_LOG" >/dev/null 2>&1; then
  echo "Installer unexpectedly started a service in --skip-enrollment mode." >&2
  exit 1
fi

if [ -f /etc/sudoers.d/sslguard-nginx ]; then
  if ! grep -F '/usr/sbin/nginx -t' /etc/sudoers.d/sslguard-nginx >/dev/null ||
     ! grep -F '/usr/bin/systemctl reload nginx' /etc/sudoers.d/sslguard-nginx >/dev/null; then
    echo "Nginx sudoers allowlist does not match the two approved commands." >&2
    exit 1
  fi
  if command -v visudo >/dev/null 2>&1; then
    visudo -cf /etc/sudoers.d/sslguard-nginx >/dev/null
  fi
fi

SERVER_BIN="$PACKAGE_DIR/sslguard-server"
SERVER_VERSION=$("$SERVER_BIN" --version)
case "$SERVER_VERSION" in
  "SSLGuard Server "*) ;;
  *)
    echo "Server binary cannot execute on this container architecture: $SERVER_VERSION" >&2
    exit 1
    ;;
esac

sh "$PACKAGE_DIR/install-server-linux.sh" "$SERVER_BIN"

if ! id sslguard-server >/dev/null 2>&1 || ! getent group sslguard-server >/dev/null 2>&1; then
  echo "Server installer did not create the restricted sslguard-server account and group." >&2
  exit 1
fi
if [ "$(stat -c '%a' /var/lib/sslguard-server)" != "700" ] ||
   [ "$(stat -c '%U:%G' /var/lib/sslguard-server)" != "sslguard-server:sslguard-server" ]; then
  echo "Server data directory has incorrect ownership or permissions." >&2
  exit 1
fi
if [ "$(stat -c '%a' /etc/sslguard/server.env)" != "640" ] ||
   [ "$(stat -c '%U:%G' /etc/sslguard/server.env)" != "root:sslguard-server" ]; then
  echo "Server environment file has incorrect ownership or permissions." >&2
  exit 1
fi
SERVER_TLS_DIR_MODE=$(stat -c '%a' /etc/sslguard/server)
case "$SERVER_TLS_DIR_MODE" in
  750|2750) ;;
  *)
    echo "Server TLS configuration directory has unexpected mode: $SERVER_TLS_DIR_MODE" >&2
    exit 1
    ;;
esac
if [ "$(stat -c '%U:%G' /etc/sslguard/server)" != "root:sslguard-server" ]; then
  echo "Server TLS configuration directory has incorrect ownership." >&2
  exit 1
fi
if ! grep -F 'User=sslguard-server' /etc/systemd/system/sslguard-server.service >/dev/null ||
   ! grep -F 'Group=sslguard-server' /etc/systemd/system/sslguard-server.service >/dev/null ||
   ! grep -F 'ProtectSystem=strict' /etc/systemd/system/sslguard-server.service >/dev/null; then
  echo "Installed server systemd unit is missing the expected service identity or sandboxing." >&2
  exit 1
fi
if [ "$(/usr/local/bin/sslguard-server --version)" != "$SERVER_VERSION" ]; then
  echo "Installed Server version does not match the release package." >&2
  exit 1
fi

if command -v runuser >/dev/null 2>&1; then
  SERVER_PREFLIGHT=$(runuser -u sslguard-server -- /usr/local/bin/sslguard-server --check-config --listen=127.0.0.1:8443 --data-dir=/var/lib/sslguard-server --server-names=localhost --http-01-port=80 --allow-private-probes=false)
else
  SERVER_PREFLIGHT=$(su -s /bin/sh -c 'exec "$@"' sslguard-server sh /usr/local/bin/sslguard-server --check-config --listen=127.0.0.1:8443 --data-dir=/var/lib/sslguard-server --server-names=localhost --http-01-port=80 --allow-private-probes=false)
fi
case "$SERVER_PREFLIGHT" in
  *"SSLGuard Server configuration is valid"*) ;;
  *)
    echo "Server configuration preflight did not succeed: $SERVER_PREFLIGHT" >&2
    exit 1
    ;;
esac

# Re-running the server installer must preserve existing environment settings.
printf '\n# container-smoke-preserve-me\n' >> /etc/sslguard/server.env
SERVER_ENV_BEFORE=$(sha256sum /etc/sslguard/server.env)
sh "$PACKAGE_DIR/install-server-linux.sh" "$SERVER_BIN"
SERVER_ENV_AFTER=$(sha256sum /etc/sslguard/server.env)
if [ "$SERVER_ENV_BEFORE" != "$SERVER_ENV_AFTER" ]; then
  echo "Re-running the server installer changed the existing environment file." >&2
  exit 1
fi

if grep -E '(^| )(enable|start)( |$)' "$SYSTEMCTL_LOG" >/dev/null 2>&1; then
  echo "An installer unexpectedly started or enabled a service in this container smoke test." >&2
  exit 1
fi

echo "PASS: Linux Agent and Server binaries, restricted accounts, file permissions, systemd units, config-preserving upgrades and enrollment-token cleanup."
echo "NOTE: This container test does not start a real systemd manager or validate a physical server/kernel."
