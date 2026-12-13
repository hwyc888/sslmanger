#!/usr/bin/env sh
set -eu

AGENT_BINARY="${1:-}"
TEST_BINARY_SOURCE="${2:-}"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
UNINSTALL_SCRIPT="$SCRIPT_DIR/uninstall-agent-linux.sh"
SITE_CONF="/etc/nginx/conf.d/sslguard-sudoers-smoke.conf"
HOSTNAME="sslguard.example.test"
CERT_DIR="/etc/sslguard/certs/$HOSTNAME"
TEST_BINARY=""

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this acceptance test as root (sudo)." >&2
  exit 1
fi
if [ ! -f "$AGENT_BINARY" ] || [ ! -f "$TEST_BINARY_SOURCE" ]; then
  echo "Usage: $0 <sslguard-agent-binary> <integration-test-binary>" >&2
  exit 2
fi
if ! command -v systemctl >/dev/null 2>&1 ||
  ! systemctl show --property=Version >/dev/null 2>&1 ||
  ! command -v nginx >/dev/null 2>&1 ||
  ! command -v openssl >/dev/null 2>&1 ||
  ! command -v visudo >/dev/null 2>&1 ||
  ! command -v update-ca-certificates >/dev/null 2>&1; then
  echo "systemd, Nginx, OpenSSL, and visudo are required." >&2
  exit 1
fi
if [ -e /etc/sudoers.d/sslguard-nginx ] ||
  [ -e /etc/systemd/system/sslguard-agent.service ] ||
  [ -e /var/lib/sslguard-agent ] ||
  [ -e /etc/sslguard ] ||
  [ -e /usr/local/bin/sslguard-agent ] ||
  [ -e "$SITE_CONF" ] ||
  [ -e /usr/local/share/ca-certificates/sslguard-sudoers-smoke-ca.crt ]; then
  echo "Existing SSLGuard Agent or Nginx integration state detected; refusing to alter it." >&2
  exit 1
fi
TMP_DIR=$(mktemp -d /tmp/sslguard-nginx-sudoers.XXXXXX)
TEST_BINARY=$(mktemp /tmp/sslguard-nginx-sudoers.XXXXXX)

cleanup() {
  rm -f "$SITE_CONF"
  rm -f /usr/local/share/ca-certificates/sslguard-sudoers-smoke-ca.crt
  update-ca-certificates >/dev/null 2>&1 || true
  systemctl reload nginx >/dev/null 2>&1 || systemctl restart nginx >/dev/null 2>&1 || true
  sh "$UNINSTALL_SCRIPT" >/dev/null 2>&1 || true
  rm -rf /etc/sslguard /var/lib/sslguard-agent
  rm -f /usr/local/bin/sslguard-agent /usr/local/bin/sslguard-agent.new "$TEST_BINARY"
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT HUP INT TERM

install -m 0755 "$TEST_BINARY_SOURCE" "$TEST_BINARY"
sh "$SCRIPT_DIR/install-agent-linux.sh" "$AGENT_BINARY"

mkdir -p "$CERT_DIR"
chown root:sslguard "$CERT_DIR"
chmod 2770 "$CERT_DIR"
openssl req -x509 -nodes -newkey rsa:2048 -days 1 \
  -keyout "$TMP_DIR/initial.key" \
  -out "$TMP_DIR/initial.crt" \
  -subj "/CN=$HOSTNAME" \
  -addext "subjectAltName=DNS:$HOSTNAME"
openssl req -x509 -nodes -newkey rsa:2048 -days 1 \
  -keyout "$TMP_DIR/test-ca.key" \
  -out "$TMP_DIR/test-ca.crt" \
  -subj "/CN=SSLGuard Integration Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
chown root:sslguard "$TMP_DIR" "$TMP_DIR/test-ca.key"
chmod 0750 "$TMP_DIR"
chmod 0640 "$TMP_DIR/test-ca.key"
chmod 0644 "$TMP_DIR/test-ca.crt"
install -o root -g root -m 0644 "$TMP_DIR/test-ca.crt" /usr/local/share/ca-certificates/sslguard-sudoers-smoke-ca.crt
update-ca-certificates
if ! grep -q "SSLGuard Integration Test CA" /etc/ssl/certs/ca-certificates.crt; then
  echo "Integration CA was not added to the system trust store." >&2
  exit 1
fi
install -o root -g sslguard -m 0644 "$TMP_DIR/initial.crt" "$CERT_DIR/fullchain.pem"
install -o root -g sslguard -m 0640 "$TMP_DIR/initial.key" "$CERT_DIR/privkey.pem"

cat > "$SITE_CONF" <<EOF
server {
    listen 127.0.0.1:18444 ssl;
    server_name $HOSTNAME;
    ssl_certificate $CERT_DIR/fullchain.pem;
    ssl_certificate_key $CERT_DIR/privkey.pem;
    location / {
        return 200 "sslguard-sudoers-ok";
    }
}
EOF

systemctl enable --now nginx
nginx -t
systemctl reload nginx
sudo -u sslguard -- env -u SSL_CERT_FILE SSLGUARD_TEST_CA_CERT="$TMP_DIR/test-ca.crt" SSLGUARD_TEST_CA_KEY="$TMP_DIR/test-ca.key" "$TEST_BINARY" -test.run TestDeployNginxThroughRestrictedSudoers -test.v

trap - EXIT HUP INT TERM
cleanup
echo "Nginx deployment through the real sslguard sudoers allowlist, systemd reload, TLS verification, and rollback acceptance passed."
