#!/usr/bin/env sh
set -eu

PACKAGE_DIR="${1:-.}"
PACKAGE_DIR=$(CDPATH= cd -- "$PACKAGE_DIR" && pwd)
REPORT_FILE="${2:-$PACKAGE_DIR/sslguard-linux-compatibility-report.txt}"
OS_ID="unknown"
OS_VERSION_ID="unknown"
OS_PRETTY_NAME="Linux"
OS_ID_LIKE=""
if [ -r /etc/os-release ]; then
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_VERSION_ID="${VERSION_ID:-unknown}"
  OS_PRETTY_NAME="${PRETTY_NAME:-Linux}"
  OS_ID_LIKE="${ID_LIKE:-}"
fi

MACHINE=$(uname -m)
case "$MACHINE" in
  x86_64|amd64) EXPECTED_ARCH="amd64" ;;
  aarch64|arm64) EXPECTED_ARCH="arm64" ;;
  loongarch64) EXPECTED_ARCH="loong64" ;;
  *) EXPECTED_ARCH="unsupported" ;;
esac

FAILURES=0
WARNINGS=0
: > "$REPORT_FILE"

record() { printf '%s\n' "$1" | tee -a "$REPORT_FILE"; }
pass() { record "[PASS] $1"; }
warn() { WARNINGS=$((WARNINGS + 1)); record "[WARN] $1"; }
fail() { FAILURES=$((FAILURES + 1)); record "[FAIL] $1"; }

record "SSLGuard Linux compatibility preflight"
record "========================================"
record "Distribution: $OS_PRETTY_NAME"
record "OS ID: $OS_ID"
record "OS version: $OS_VERSION_ID"
record "OS ID_LIKE: ${OS_ID_LIKE:-not declared}"
record "Kernel: $(uname -sr)"
record "Machine: $MACHINE"
record "Expected package architecture: $EXPECTED_ARCH"
record "Package directory: $PACKAGE_DIR"
record "Report: $REPORT_FILE"
record ""

if [ "$EXPECTED_ARCH" = "unsupported" ]; then
  fail "Unsupported CPU architecture: $MACHINE"
else
  pass "CPU architecture is recognized ($EXPECTED_ARCH)"
fi

if command -v systemctl >/dev/null 2>&1; then
  if systemctl show --property=Version >/dev/null 2>&1; then
    SYSTEMD_VERSION=$(systemctl show --property=Version --value 2>/dev/null || true)
    pass "systemd system manager is reachable (version ${SYSTEMD_VERSION:-unknown})"
  else
    fail "systemctl exists but the system manager is not reachable"
  fi
else
  fail "systemctl is missing; this Agent package requires systemd"
fi

for command_name in sh uname id getent groupadd useradd usermod install chown chmod; do
  if command -v "$command_name" >/dev/null 2>&1; then
    pass "Required command found: $command_name"
  else
    fail "Required command missing: $command_name"
  fi
done

if command -v runuser >/dev/null 2>&1 || command -v su >/dev/null 2>&1; then
  pass "A restricted-user execution helper is available (runuser/su)"
else
  fail "Neither runuser nor su is available"
fi

if command -v sudo >/dev/null 2>&1 && command -v visudo >/dev/null 2>&1; then
  pass "sudo and visudo are available for restricted Nginx deployment"
else
  warn "sudo/visudo is missing; Agent heartbeat works, but Nginx deployment cannot be enabled by the installer"
fi

AGENT="$PACKAGE_DIR/sslguard-agent"
UPDATER="$PACKAGE_DIR/sslguard-agent-updater"
SERVER="$PACKAGE_DIR/sslguard-server"
BACKUP="$PACKAGE_DIR/sslguard-backup"
for binary in "$AGENT" "$UPDATER" "$SERVER" "$BACKUP"; do
  if [ ! -f "$binary" ]; then
    fail "Release binary missing: $(basename "$binary")"
    continue
  fi
  if [ ! -x "$binary" ]; then
    fail "Release binary is not executable: $(basename "$binary")"
    continue
  fi
  pass "Release binary exists and is executable: $(basename "$binary")"
done

if [ -x "$AGENT" ]; then
  if AGENT_VERSION=$("$AGENT" version 2>&1); then
    case "$AGENT_VERSION" in
      "SSLGuard Agent "*) pass "Agent binary executes: $AGENT_VERSION" ;;
      *) fail "Agent version command returned unexpected output: $AGENT_VERSION" ;;
    esac
  else
    fail "Agent binary cannot execute on this host: $AGENT_VERSION"
  fi
fi

if [ -f "$PACKAGE_DIR/install-agent-linux.sh" ]; then
  if sh -n "$PACKAGE_DIR/install-agent-linux.sh"; then
    pass "Agent installer shell syntax is valid"
  else
    fail "Agent installer shell syntax check failed"
  fi
else
  fail "Agent installer script is missing"
fi

if [ -f "$PACKAGE_DIR/sslguard-agent.service" ]; then
  pass "Agent systemd unit is present"
else
  fail "Agent systemd unit is missing"
fi

if [ -r /proc/sys/kernel/osrelease ]; then
  record "Kernel release detail: $(cat /proc/sys/kernel/osrelease)"
fi
if command -v getconf >/dev/null 2>&1; then
  record "Userspace word size: $(getconf LONG_BIT 2>/dev/null || echo unknown)-bit"
fi
if command -v openssl >/dev/null 2>&1; then
  record "OpenSSL: $(openssl version 2>/dev/null || echo unknown)"
else
  warn "OpenSSL CLI is absent; this is not required for Agent heartbeat, but useful for TLS troubleshooting"
fi
if command -v getenforce >/dev/null 2>&1; then
  record "SELinux mode: $(getenforce 2>/dev/null || echo unknown)"
elif [ -r /sys/fs/selinux/enforce ]; then
  record "SELinux mode: kernel SELinux interface detected"
else
  record "SELinux mode: not detected"
fi

record ""
record "Summary: failures=$FAILURES warnings=$WARNINGS"
if [ "$FAILURES" -gt 0 ]; then
  record "Result: NOT READY - resolve failures before installation"
  exit 1
fi
record "Result: PRECHECK PASSED - this is not a substitute for service/renewal/deployment acceptance"
