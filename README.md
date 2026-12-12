# SSLGuard

SSLGuard is an independent SSL/TLS certificate management control center for Windows and Linux environments. The project follows the **SSLGuard Software Development Technical Specification (Codex Execution Edition), V1.0** as its architecture baseline.

## Current release status

**Release: 0.2.0 — ACME issuance and managed-certificate foundation. This is not yet the complete V1.0 product.**

Implemented:

- Go control center with SQLite persistence and a React/TypeScript management console.
- Administrator bearer-token bootstrap and domain registration.
- Asynchronous public TLS certificate discovery with SAN, issuer, serial number, SHA-256 fingerprint, validity and chain metadata.
- SSRF protection: private, loopback, link-local and reserved IP ranges are blocked by default. Private probing requires `--allow-private-probes`.
- Agent enrollment with one-time tokens, local ECDSA identity keys, server-issued client certificates, mTLS heartbeat and task-poll foundation.
- AES-256-GCM vault for ACME account keys, certificate private keys and DNS credentials. The vault key is stored separately as `vault.key` with restricted file permissions.
- ACME certificate issuance through lego/v5, including Let's Encrypt, Let's Encrypt staging, ZeroSSL (email-based EAB), and other CA directory codes exposed by lego. CAs that require EAB need their account credentials.
- HTTP-01 standalone challenge and DNS-01 Cloudflare provider.
- PEM and PFX/P12 certificate import with domain, validity and certificate/private-key matching checks.
- Managed certificate metadata, manual renewal endpoint, and authenticated ZIP download containing `fullchain.pem` and `privkey.pem`.
- Windows AMD64 and Linux AMD64 CI builds, Go tests, `go vet`, and UI production build.

Not yet implemented or not yet production-verified:

- Scheduled unattended renewal, retry/backoff policy and notification providers (Phase 5).
- DNS providers beyond Cloudflare and provider-specific commercial CA APIs.
- PFX import/export and automated Windows certificate-store/IIS deployment.
- Linux Nginx/Apache/Caddy deployment, post-deployment TLS verification and automatic rollback.
- Persistent Agent task execution, signed deployment task payloads, local backup/rollback and Agent upgrade.
- Full RBAC, key rotation workflow, encrypted backup/restore and security acceptance suite.

Do not treat 0.2.0 as an unattended production renewal/deployment system. ACME integration has compile/unit-test coverage, but live issuance depends on a domain you control, DNS/API authorization, public reachability and the selected CA's account policies. No live certificate was issued during the CI build.

## Quick start (Windows)

1. Extract the Windows release package.
2. Start the control center (HTTP-01 requires inbound TCP port 80 to be available on the public validation path):

```powershell
.\sslguard-server.exe --listen 127.0.0.1:8443 --data-dir C:\ProgramData\SSLGuard --http-01-port 80
```

3. On first start, read the administrator bearer token from `admin.token` and the one-time Agent enrollment token from `enrollment.token` in the protected data directory. Keep both secret.
4. Open `https://localhost:8443`. For remote access, configure a trusted TLS certificate using `--tls-cert` and `--tls-key`, a proper server name and firewall policy.
5. Enter the administrator token in the web console.
6. Add a domain to discover its currently presented public certificate, or use **申请 / 托管新证书** to request a certificate through ACME.

The default listener binds to loopback only. For a remote control center:

```powershell
.\sslguard-server.exe --listen 0.0.0.0:8443 --data-dir C:\ProgramData\SSLGuard --server-names sslguard.example.com --tls-cert C:\certs\fullchain.pem --tls-key C:\certs\privkey.pem --http-01-port 80
```

## ACME issuance

### HTTP-01

- The managed domain must resolve publicly to the validation server or a reverse proxy that forwards `/.well-known/acme-challenge/` to SSLGuard.
- The ACME validation path must be reachable on TCP port 80. A custom `--http-01-port` only changes the local listener; it does not change the CA's required public port. Configure the network/proxy accordingly.
- Wildcard certificates cannot use HTTP-01.

### DNS-01 (Cloudflare)

- Select DNS-01 and provide a Cloudflare API Token with the minimum required `Zone:Read` and `DNS:Edit` permissions.
- Wildcard certificates require DNS-01.
- The token is encrypted in the SSLGuard vault and is not returned by the API.

### Supported CA directory codes

The UI currently exposes Let's Encrypt, Let's Encrypt staging, ZeroSSL, Google Trust Services, Actalis, GlobalSign, DigiCert, Sectigo and SSL.com directory codes. Some CAs require EAB, specific account plans or additional approval. ZeroSSL uses its email-based EAB flow; other CAs that advertise `externalAccountRequired` must be supplied with EAB credentials. CA availability and issuance policy are controlled by the CA, not SSLGuard.

### API endpoints

All management endpoints require `Authorization: Bearer <admin-token>`.

- `POST /api/v1/acme/issue` — create an asynchronous ACME issuance job.
- `GET /api/v1/managed-certificates` — list managed certificate metadata.
- `GET /api/v1/managed-certificates/{id}` — read managed certificate metadata.
- `POST /api/v1/managed-certificates/{id}/renew` — manually trigger renewal.
- `POST /api/v1/managed-certificates/import` — import PEM certificate and private key.
- `GET /api/v1/managed-certificates/{id}/download` — download a ZIP containing `fullchain.pem` and `privkey.pem`.
- `GET /api/v1/jobs/{id}` — poll asynchronous task status.

Example issuance request:

```json
{
  "domains": ["example.com", "www.example.com"],
  "email": "admin@example.com",
  "ca": "letsencrypt-staging",
  "challenge": "http-01"
}
```

For Cloudflare DNS-01, add `"dnsProvider":"cloudflare"` and `"dnsApiToken":"<token>"`. Never put real credentials in source control, screenshots or support logs.

## Agent enrollment

For the built-in self-signed control-center certificate, copy `agent-ca.crt` to the target server through a trusted channel and verify its SHA-256 fingerprint from the server startup log.

```powershell
.\sslguard-agent.exe enroll --server https://sslguard.example.com:8443 --token ONE_TIME_TOKEN --name web-01 --server-ca .\agent-ca.crt --data-dir C:\ProgramData\SSLGuard\Agent
.\sslguard-agent.exe run --config C:\ProgramData\SSLGuard\Agent\agent.json
```

The current Agent reports heartbeat and polls the task endpoint. Production certificate installation tasks are not yet enabled.

## ACME certificate issuance preview (0.2.0)

The authenticated API `POST /api/v1/acme/obtain` can issue a certificate through an ACME-compatible CA. The management UI currently defaults to the Let's Encrypt staging directory so the first issuance can be tested without consuming production issuance limits.

Example (HTTP-01; the control center must be reachable on public TCP port 80 for every requested domain):

```json
{
  "domains": ["example.com", "www.example.com"],
  "email": "admin@example.com",
  "caDirectory": "https://acme-staging-v02.api.letsencrypt.org/directory",
  "challenge": "http-01"
}
```

Example (DNS-01 with a least-privilege Cloudflare API token):

```json
{
  "domains": ["example.com", "*.example.com"],
  "email": "admin@example.com",
  "caDirectory": "https://acme-staging-v02.api.letsencrypt.org/directory",
  "challenge": "dns-01",
  "dnsProvider": "cloudflare",
  "dnsToken": "CLOUDFLARE_DNS_EDIT_AND_ZONE_READ_TOKEN"
}
```

For ACME providers that require External Account Binding, pass both `eabKid` and `eabHmac`. ZeroSSL EAB can be generated using the account email through its supported API.

The API returns certificate metadata and local file paths only; it never returns the issued private key. Certificate files are written under `data/issued/` and ACME account key material under `data/accounts/`, both with restrictive permissions. Back up the complete data directory securely.

**Limitations:** this is an issuance preview, not unattended renewal. DNS credentials are not yet persisted in an encrypted vault; only Cloudflare DNS-01 is currently wired as a DNS provider; certificate import, deployment adapters, live TLS verification and rollback are not yet available. Do not replace production certificates manually based solely on the returned file paths.

## Linux

```bash
./sslguard-server --listen 127.0.0.1:8443 --data-dir ./data --http-01-port 80
./sslguard-agent enroll --server https://sslguard.example.com:8443 --token ONE_TIME_TOKEN --name linux-web-01 --server-ca ./agent-ca.crt --data-dir /var/lib/sslguard-agent
./sslguard-agent run --config /var/lib/sslguard-agent/agent.json
```

A systemd unit template is provided under `deployments/systemd/`. Review paths and service-user permissions before enabling it.

## Data protection and backups

- `vault.key` encrypts ACME account keys, managed certificate private keys and DNS credentials. **Back up `vault.key` together with `sslguard.db` and the data directory.** Losing the vault key makes encrypted secrets unrecoverable.
- Protect backups with encryption and restrict access. Do not copy `vault.key` to the same unprotected location as a database backup.
- Downloaded ZIP files contain private keys; store and transmit them as secrets and remove temporary copies securely.

## Build

CI uses Go 1.25.14 and Node 22.16.0. The SQLite driver is pure Go (no CGO dependency).

```bash
go mod tidy
go test ./...
go vet ./...
cd ui && npm ci && npm run build
```

## Security notes

- Use a trusted TLS certificate for a remotely accessible control center.
- Enrollment tokens are one-time and expire after 15 minutes.
- A domain name alone only permits read-only discovery of the public certificate; it does not grant access to the private key or hosting server.
- Private IP probing is disabled by default to reduce SSRF risk.
- Agent operations are not a general remote shell; arbitrary Shell/PowerShell execution is not provided.
- The control center's administrator token, Agent CA private key and vault key must be protected.

## License

MIT. See `LICENSE`.
