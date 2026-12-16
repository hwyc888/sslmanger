#!/bin/sh
set -u

section() {
  printf '\n===== %s =====\n' "$1"
}

show_file() {
  if [ -r "$1" ]; then
    printf '%s\n' "--- $1"
    cat "$1"
  else
    printf '%s: not present or unreadable\n' "$1"
  fi
}

show_stat() {
  if [ -e "$1" ] || [ -L "$1" ]; then
    stat -c '%A %a %U:%G %n' "$1" 2>&1 || ls -ld "$1" 2>&1
  else
    printf '%s: not present\n' "$1"
  fi
}

section "Operating system"
show_file /etc/os-release
if [ -r /etc/os-version ]; then
  show_file /etc/os-version
fi

section "Kernel and architecture"
uname -s
uname -r
uname -m
if command -v getconf >/dev/null 2>&1; then
  getconf LONG_BIT
fi

section "Init system"
if command -v systemd >/dev/null 2>&1; then
  systemd --version 2>&1 | head -n 1
else
  echo "systemd binary: not found"
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl show sslguard-agent.service --property=LoadState --property=ActiveState --property=UnitFileState --no-pager 2>&1 || true
else
  echo "systemctl: not found"
fi

section "Required system commands"
for name in sh systemctl groupadd useradd usermod getent runuser su install chown chmod visudo sudo nginx; do
  if command -v "$name" >/dev/null 2>&1; then
    printf '%s: %s\n' "$name" "$(command -v "$name")"
  else
    printf '%s: not found\n' "$name"
  fi
done

section "SSLGuard Agent binary"
if [ -x /var/lib/sslguard-agent/bin/sslguard-agent ]; then
  /var/lib/sslguard-agent/bin/sslguard-agent version 2>&1 || true
elif command -v sslguard-agent >/dev/null 2>&1; then
  sslguard-agent version 2>&1 || true
else
  echo "SSLGuard Agent binary: not found"
fi

section "Agent service account"
if command -v getent >/dev/null 2>&1; then
  getent passwd sslguard || true
  getent group sslguard || true
fi

section "Agent file metadata (contents are never read)"
for path in \
  /var/lib/sslguard-agent \
  /var/lib/sslguard-agent/agent.json \
  /var/lib/sslguard-agent/agent.crt \
  /var/lib/sslguard-agent/agent.key \
  /var/lib/sslguard-agent/server-ca.crt \
  /var/lib/sslguard-agent/bin/sslguard-agent \
  /var/lib/sslguard-agent/bin/sslguard-agent-updater \
  /etc/systemd/system/sslguard-agent.service \
  /etc/sudoers.d/sslguard-nginx; do
  show_stat "$path"
done

section "Systemd unit security settings"
if [ -r /etc/systemd/system/sslguard-agent.service ]; then
  grep -E '^(User|Group|ExecStart|ExecStartPre|Restart|UMask|ProtectSystem|ProtectHome|ReadWritePaths|NoNewPrivileges)=' /etc/systemd/system/sslguard-agent.service || true
else
  echo "Agent systemd unit: not found"
fi

section "Report safety"
echo "This report contains OS/build metadata, service state and file permissions only."
echo "It does not read agent.json, agent.key, enrollment tokens, Vault data or certificate contents."
