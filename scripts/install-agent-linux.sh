#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SKIP_ENROLL=0
if [ "${1:-}" = "--skip-enrollment" ]; then
  SKIP_ENROLL=1
  shift
fi
BIN_SOURCE="${1:-$SCRIPT_DIR/sslguard-agent}"
BIN_DIR=$(CDPATH= cd -- "$(dirname -- "$BIN_SOURCE")" && pwd)
BIN_SOURCE="$BIN_DIR/$(basename -- "$BIN_SOURCE")"
UPDATER_SOURCE="$BIN_DIR/sslguard-agent-updater"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/sslguard-agent"
DATA_BIN_DIR="$DATA_DIR/bin"
SUDOERS_FILE="/etc/sudoers.d/sslguard-nginx"
UNIT_FILE="/etc/systemd/system/sslguard-agent.service"
SUDOERS_TMP=""
TTY_STATE=""
ENROLL_TOKEN_FILE=""
was_active=0
had_unit=0
had_config=0

cleanup() {
  if [ -n "$TTY_STATE" ] && [ -r /dev/tty ]; then
    stty "$TTY_STATE" < /dev/tty 2>/dev/null || true
    TTY_STATE=""
  fi
  if [ -n "$SUDOERS_TMP" ]; then
    rm -f "$SUDOERS_TMP"
  fi
  if [ -n "$ENROLL_TOKEN_FILE" ]; then
    rm -f "$ENROLL_TOKEN_FILE"
  fi
  if [ "$was_active" -eq 1 ]; then
    systemctl start sslguard-agent.service >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this installer as root (for example: sudo ./install-agent-linux.sh)." >&2
  exit 1
fi
if [ "$(uname -s)" != "Linux" ]; then
  echo "This package supports Linux only." >&2
  exit 1
fi

MACHINE=$(uname -m)
case "$MACHINE" in
  x86_64|amd64) PACKAGE_ARCH="amd64" ;;
  aarch64|arm64) PACKAGE_ARCH="arm64" ;;
  loongarch64) PACKAGE_ARCH="loong64" ;;
  *)
    echo "Unsupported CPU architecture: $MACHINE. Supported architectures: x86_64, aarch64, loongarch64." >&2
    exit 1
    ;;
esac

OS_ID="unknown"
OS_PRETTY_NAME="Linux"
if [ -r /etc/os-release ]; then
  OS_ID=$(sed -n 's/^ID=//p' /etc/os-release | head -n 1 | tr -d '"' || true)
  OS_PRETTY_NAME=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | head -n 1 | sed 's/^"//; s/"$//' || true)
  [ -n "$OS_ID" ] || OS_ID="unknown"
  [ -n "$OS_PRETTY_NAME" ] || OS_PRETTY_NAME="Linux"
fi
echo "Detected platform: $OS_PRETTY_NAME ($OS_ID), $MACHINE"

if [ ! -f "$BIN_SOURCE" ]; then
  echo "Agent binary not found: $BIN_SOURCE" >&2
  exit 1
fi
if [ ! -f "$UPDATER_SOURCE" ]; then
  echo "Agent updater helper not found: $UPDATER_SOURCE" >&2
  exit 1
fi
AGENT_VERSION=$("$BIN_SOURCE" version 2>/dev/null || true)
case "$AGENT_VERSION" in
  "SSLGuard Agent "*) ;;
  *)
    echo "The selected Agent binary is invalid or cannot run on this CPU architecture: $BIN_SOURCE" >&2
    exit 1
    ;;
esac
if ! command -v systemctl >/dev/null 2>&1 || ! systemctl show --property=Version >/dev/null 2>&1; then
  echo "A running systemd system manager is required. SysVinit/OpenRC-only systems are not supported by this installer." >&2
  exit 1
fi
for required in groupadd useradd usermod getent install chown chmod; do
  if ! command -v "$required" >/dev/null 2>&1; then
    echo "Required system command is missing: $required" >&2
    exit 1
  fi
done
if ! command -v runuser >/dev/null 2>&1 && ! command -v su >/dev/null 2>&1; then
  echo "runuser or su is required to enroll the Agent as its restricted service account." >&2
  exit 1
fi

run_as_sslguard() {
  if command -v runuser >/dev/null 2>&1; then
    runuser -u sslguard -- "$@"
  else
    su -s /bin/sh -c 'exec "$@"' sslguard sh "$@"
  fi
}

if [ -f "$SCRIPT_DIR/sslguard-agent.service" ]; then
  UNIT_SOURCE="$SCRIPT_DIR/sslguard-agent.service"
elif [ -f "$SCRIPT_DIR/../deployments/systemd/sslguard-agent.service" ]; then
  UNIT_SOURCE="$SCRIPT_DIR/../deployments/systemd/sslguard-agent.service"
else
  echo "Agent systemd unit not found beside the package or in deployments/systemd." >&2
  exit 1
fi

if [ -e "$UNIT_FILE" ]; then
  had_unit=1
fi
if [ -f "$DATA_DIR/agent.json" ]; then
  had_config=1
fi

if ! getent group sslguard >/dev/null 2>&1; then
  groupadd --system sslguard
fi
NOLOGIN=$(command -v nologin 2>/dev/null || true)
if [ -z "$NOLOGIN" ]; then
  for candidate in /usr/sbin/nologin /sbin/nologin; do
    if [ -x "$candidate" ]; then
      NOLOGIN="$candidate"
      break
    fi
  done
fi
if [ -z "$NOLOGIN" ] || [ ! -x "$NOLOGIN" ]; then
  echo "A nologin shell is required for the restricted sslguard Agent account." >&2
  exit 1
fi
if ! id sslguard >/dev/null 2>&1; then
  useradd --system --home "$DATA_DIR" --shell "$NOLOGIN" --gid sslguard sslguard
else
  usermod --gid sslguard --shell "$NOLOGIN" sslguard
fi

if systemctl is-active --quiet sslguard-agent.service; then
  was_active=1
  systemctl stop sslguard-agent.service
fi

install -d -m 0755 "$INSTALL_DIR"
install -d -o sslguard -g sslguard -m 0700 "$DATA_DIR"
install -d -o sslguard -g sslguard -m 0755 "$DATA_BIN_DIR"
install -d -o root -g sslguard -m 2770 /etc/sslguard /etc/sslguard/certs /etc/sslguard/backups

if [ ! -f "$DATA_BIN_DIR/sslguard-agent" ] && [ -f "$INSTALL_DIR/sslguard-agent" ] && [ ! -L "$INSTALL_DIR/sslguard-agent" ]; then
  install -o sslguard -g sslguard -m 0755 "$INSTALL_DIR/sslguard-agent" "$DATA_BIN_DIR/sslguard-agent"
fi
install -o sslguard -g sslguard -m 0755 "$BIN_SOURCE" "$DATA_BIN_DIR/sslguard-agent.new"
mv -f "$DATA_BIN_DIR/sslguard-agent.new" "$DATA_BIN_DIR/sslguard-agent"
install -o sslguard -g sslguard -m 0755 "$UPDATER_SOURCE" "$DATA_BIN_DIR/sslguard-agent-updater"
chown -R sslguard:sslguard "$DATA_DIR"
chmod 0700 "$DATA_DIR"
ln -sfn "$DATA_BIN_DIR/sslguard-agent" "$INSTALL_DIR/sslguard-agent"
chown -h root:root "$INSTALL_DIR/sslguard-agent"
chown -R root:sslguard /etc/sslguard
chmod 2770 /etc/sslguard /etc/sslguard/certs /etc/sslguard/backups

# The Nginx allowlist is optional for heartbeat-only Agents. When sudo and
# visudo are installed, validate the exact two-command rule before enabling it.
if command -v sudo >/dev/null 2>&1 && command -v visudo >/dev/null 2>&1 && [ -x /usr/bin/systemctl ] && [ -d /etc/sudoers.d ]; then
  SUDOERS_TMP=$(mktemp)
  cat > "$SUDOERS_TMP" <<'EOF'
sslguard ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/bin/systemctl reload nginx
EOF
  chmod 0440 "$SUDOERS_TMP"
  visudo -cf "$SUDOERS_TMP" >/dev/null
  install -o root -g root -m 0440 "$SUDOERS_TMP" "$SUDOERS_FILE"
  rm -f "$SUDOERS_TMP"
  SUDOERS_TMP=""
else
  echo "Warning: sudo and/or visudo is not installed. Agent heartbeat works, but Nginx certificate deployment requires the sudo package and a validated sudoers rule."
fi

install -o root -g root -m 0644 "$UNIT_SOURCE" "$UNIT_FILE"
systemctl daemon-reload

if [ "$SKIP_ENROLL" -eq 0 ] && [ ! -f "$DATA_DIR/agent.json" ]; then
  echo ""
  echo "First-time SSLGuard Agent enrollment"
  printf "Control-center HTTPS URL (for example https://sslguard.example.com:8443): "
  IFS= read -r SERVER_URL
  case "$SERVER_URL" in
    https://*) ;;
    *)
      echo "The control-center URL must start with https://." >&2
      exit 1
      ;;
  esac

  printf "One-time enrollment token (input hidden): "
  if [ -r /dev/tty ] && [ -t 0 ] && command -v stty >/dev/null 2>&1; then
    TTY_STATE=$(stty -g < /dev/tty)
    stty -echo < /dev/tty
    IFS= read -r ENROLL_TOKEN
    stty "$TTY_STATE" < /dev/tty
    TTY_STATE=""
    printf "\n"
  else
    IFS= read -r ENROLL_TOKEN
  fi
  if [ -z "$ENROLL_TOKEN" ]; then
    echo "Enrollment token cannot be empty." >&2
    exit 1
  fi

  DEFAULT_NAME=$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo linux-agent)
  printf "Agent display name [%s]: " "$DEFAULT_NAME"
  IFS= read -r AGENT_NAME
  [ -n "$AGENT_NAME" ] || AGENT_NAME="$DEFAULT_NAME"
  if [ "${#AGENT_NAME}" -gt 128 ]; then
    echo "Agent display name must not exceed 128 characters." >&2
    exit 1
  fi

  DEFAULT_CA=""
  if [ -f "$SCRIPT_DIR/agent-ca.crt" ]; then
    DEFAULT_CA="$SCRIPT_DIR/agent-ca.crt"
  fi
  printf "Server CA certificate path (leave empty for a publicly trusted TLS certificate) [%s]: " "$DEFAULT_CA"
  IFS= read -r SERVER_CA
  [ -n "$SERVER_CA" ] || SERVER_CA="$DEFAULT_CA"

  ENROLL_TOKEN_FILE=$(mktemp "$DATA_DIR/.enrollment-token.XXXXXX")
  printf '%s' "$ENROLL_TOKEN" > "$ENROLL_TOKEN_FILE"
  chown sslguard:sslguard "$ENROLL_TOKEN_FILE"
  chmod 0400 "$ENROLL_TOKEN_FILE"
  unset ENROLL_TOKEN

  if [ -n "$SERVER_CA" ]; then
    case "$SERVER_CA" in
      /*) ;;
      *) SERVER_CA="$SCRIPT_DIR/$SERVER_CA" ;;
    esac
    if [ ! -f "$SERVER_CA" ]; then
      echo "Server CA certificate not found: $SERVER_CA" >&2
      exit 1
    fi
    install -o root -g sslguard -m 0644 "$SERVER_CA" "$DATA_DIR/server-ca-input.crt"
    SERVER_CA="$DATA_DIR/server-ca-input.crt"
    run_as_sslguard "$DATA_BIN_DIR/sslguard-agent" enroll --server "$SERVER_URL" --token-file "$ENROLL_TOKEN_FILE" --name "$AGENT_NAME" --server-ca "$SERVER_CA" --data-dir "$DATA_DIR"
  else
    run_as_sslguard "$DATA_BIN_DIR/sslguard-agent" enroll --server "$SERVER_URL" --token-file "$ENROLL_TOKEN_FILE" --name "$AGENT_NAME" --data-dir "$DATA_DIR"
  fi
  rm -f "$ENROLL_TOKEN_FILE"
  ENROLL_TOKEN_FILE=""
  rm -f "$DATA_DIR/server-ca-input.crt"
  chown -R sslguard:sslguard "$DATA_DIR"
  chmod 0700 "$DATA_DIR"
elif [ "$SKIP_ENROLL" -eq 1 ]; then
  echo "Enrollment skipped (automation/acceptance mode)."
elif [ "$had_config" -eq 1 ]; then
  echo "Existing Agent identity found; it will be preserved."
fi

if [ "$SKIP_ENROLL" -eq 0 ] && [ ! -f "$DATA_DIR/agent.json" ]; then
  echo "Agent enrollment did not create $DATA_DIR/agent.json." >&2
  exit 1
fi

if [ "$SKIP_ENROLL" -eq 1 ]; then
  echo "Agent installed without enrollment or service start (acceptance mode)."
elif [ "$was_active" -eq 1 ]; then
  systemctl start sslguard-agent.service
  was_active=0
  echo "Agent upgraded and the previously running service was restarted."
elif [ "$had_unit" -eq 0 ] || [ "$had_config" -eq 0 ]; then
  systemctl enable --now sslguard-agent.service
  echo "Agent enrolled, installed, enabled, and started."
else
  echo "Agent binaries and systemd unit updated. Existing service state was preserved."
fi

trap - EXIT HUP INT TERM
echo ""
echo "SSLGuard Agent installation completed."
echo "Detected OS: $OS_PRETTY_NAME ($OS_ID)"
echo "CPU architecture: $PACKAGE_ARCH"
echo "Agent version: $AGENT_VERSION"
echo "Service: sslguard-agent.service"
echo "Identity/configuration: $DATA_DIR"
echo "Check status with: systemctl status sslguard-agent"
echo "Check logs with: journalctl -u sslguard-agent -f"
echo "Check online state in SSLGuard: Resource Management -> Server Nodes"
