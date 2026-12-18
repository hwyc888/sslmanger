# SSLGuard

SSLGuard is an independent SSL/TLS certificate management control center for Windows and Linux environments. The project follows the **SSLGuard Software Development Technical Specification (Codex Execution Edition), V1.0** as its architecture baseline.

## Current release status

**Release target: 0.7.0 — cross-platform Server/Agent packages, signed Agent self-updates with rollback, Nginx/IIS deployment acceptance, and signed release artifacts. This release is not a V1.0 production-acceptance claim.**

Implemented:

- Go control center with SQLite persistence and a React/TypeScript management console.
- Administrator bearer-token bootstrap and domain registration.
- RBAC management console: current session identity, bootstrap-admin-only creation/revocation of expiring Operator/Viewer tokens, and audit-log viewing. Viewer controls are read-only; notification settings are Operator/Admin-only; audit logs, access-token administration and private-key ZIP export are Bootstrap-Admin-only.
- Audit trail for domain registration/probe completion, ACME issuance and renewal (preserving the initiating actor), certificate import/export and Agent delivery attempts, Agent enrollment/tasks, scheduled renewals, terminal notification delivery, renewal policy changes, notification configuration/tests, access-token lifecycle, authenticated authorization denials, and sensitive reads of access-token inventory, approval queue, audit logs, notification settings/events, Agent inventory, task/deployment history, renewal policies, and managed-certificate inventory/details/version history. Audit records contain identifiers and outcomes, never credentials or key material.
- Asynchronous public TLS certificate discovery with SAN, issuer, serial number, SHA-256 fingerprint, validity and chain metadata.
- SSRF protection: private, loopback, link-local and reserved IP ranges are blocked by default. Private probing requires `--allow-private-probes`.
- Agent enrollment with one-time tokens, local ECDSA identity keys, server-issued client certificates, mTLS heartbeat and task-poll foundation.
- Durable Agent task queue with mTLS-bound task leasing, per-lease tokens, expiry retry limits and completion acknowledgements; allowlisted `agent.ping` and `nginx.deploy` tasks. Ed25519 signatures bind each task ID, target Agent, kind, exact payload and creation time; Agents pin the server signing key and verify before execution, and the server verifies again before private-key delivery. Older Agents cannot claim tasks until upgraded. No arbitrary remote shell execution.
- First Linux Nginx deployment flow: private-key material is fetched separately over mTLS only by the Agent holding the active task lease; fixed certificate paths, protected backups, `nginx -t`, service reload, live TLS fingerprint verification and rollback.
- The first Windows IIS deployment flow updates an existing HTTPS binding on a named IIS site; pre-create the matching host-header/port binding and run the Windows Agent service as LocalSystem. See `docs/IIS_DEPLOYMENT.md`.
- AES-256-GCM vault for ACME account keys, certificate private keys and DNS credentials. The vault key is stored separately as `vault.key` with restricted file permissions.
- ACME certificate issuance through lego/v5, including Let's Encrypt, Let's Encrypt staging, ZeroSSL (email-based EAB), and other CA directory codes exposed by lego. CAs that require EAB need their account credentials. The provider center lists all 16 CA shortcodes exposed by the pinned lego v5.3.1 dependency and distinguishes production/staging directories; per-provider production account acceptance is not implied. Bootstrap Admins can also add reusable custom ACME providers by name and HTTPS Directory URL, test directory metadata/EAB requirements, and select the provider for issuance. Custom directories are persisted in SQLite; issued certificates retain their original Directory URL for renewal. DNS-01 challenge automation supports Cloudflare, AliDNS, Tencent Cloud DNSPod, AWS Route 53, and DigitalOcean.
- Bootstrap Admins can test DNS provider credentials and TXT create/delete permissions using a temporary ACME challenge record; test credentials are not persisted, and cleanup failures identify the record owner for manual removal.
- PEM/CRT/KEY and PFX/P12 certificate import with domain, validity and certificate/private-key matching checks; optional issuer-chain parsing.
- Managed certificate version snapshots on replacement and ACME renewal, with an authenticated history endpoint and UI.
- Dashboard expiry warnings for managed certificates within 30 days of expiration.
- Opt-in automatic ACME renewal scheduler with persistent SQLite leases, configurable 1–90 day renewal window, bounded exponential backoff and renewal job records.
- Optional Nginx auto-deployment after successful scheduled renewal when a Linux Agent target is explicitly configured.
- SMTP STARTTLS and HTTPS Webhook notification channels; notification credentials are encrypted by the local Vault, events are deduplicated and failed deliveries are retried.
- Managed certificate metadata, manual renewal endpoint, and authenticated ZIP download containing `fullchain.pem` and `privkey.pem`.
- Read-only server configuration preflight (`--check-config`) validates listener host/port and HTTP-01 port, generated-certificate server-name syntax, data-directory type, and custom TLS certificate/key match and validity; Linux systemd and the Windows Server installer run it automatically before service start/replacement.
- Hosted CI acceptance: Go tests, `go vet`, UI production build, Windows AMD64 and Linux AMD64/ARM64/LoongArch64 cross-builds, Linux systemd and Windows SCM lifecycle, Linux Agent systemd rollback and Windows Agent SCM/Watchdog rollback, real Nginx/IIS deployment and rollback, Pebble ACME issuance/renewal with mandatory-EAB coverage, DNS API contract tests for Cloudflare/DigitalOcean/Route 53/Tencent DNSPod, and notification transport/outbox security tests. AliDNS currently has constructor-level CI coverage only. Linux distribution compatibility beyond the Ubuntu CI host still requires representative vendor-system acceptance.

Not yet implemented or not yet production-verified:

- Commercial CA vendor-specific API purchase/renewal adapters; manually purchased commercial certificates remain manually renewed and re-imported.
- Live DNS-01 acceptance against an operator-owned zone for each supported provider remains pending. An opt-in, manually triggered Cloudflare + Let's Encrypt Staging workflow is available, but it is not a production-acceptance claim until an operator runs it successfully.
- Production-host acceptance for Windows IIS remains pending; hosted CI already exercises real Windows Server/IIS PFX import, SNI binding, TLS fingerprint verification, and rollback.
- Apache/Caddy deployment and broader Nginx configuration automation; Nginx virtual-host configuration is still prepared manually.
- Sensitive administrative reads of access-token inventory, approval queue, audit logs, SMTP/Webhook settings/events, Agent inventory, task/deployment history, renewal policies, and managed-certificate inventory/details/version history are audited; broader read-only and background audit policy remains part of V1.0 hardening.

Do not treat 0.7.0 as a V1.0 production-accepted unattended renewal/deployment system. The Nginx and IIS flows have hosted CI coverage but still require acceptance on the operator's actual Linux/Nginx and Windows Server/IIS hosts. Live production ACME issuance/renewal and SMTP/Webhook delivery require the operator's authorized CA account and domain, mail provider, and receiving HTTPS endpoint. Pebble CI verifies ACME issuance/renewal and mandatory EAB, but does not validate production CA policies, public DNS propagation, firewall/NAT, rate limits, or production chain policy. Commercial CA vendor-specific purchase/renewal APIs remain unimplemented. No production certificate was issued during CI.

See [Production acceptance runbook](docs/PRODUCTION_ACCEPTANCE.md) for the operator-owned acceptance gates required before a V1.0 release candidate.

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

WoTrus ACME-compatible commercial products can be connected through a custom HTTPS ACME Directory with the order's EAB KID/HMAC. SSLGuard supports the DNS-01 TXT and CNAME-delegation flow and reuses the encrypted ACME account for renewal. The supplied WoTrus guide does not include its Directory URL, and WoTrus order purchase/status APIs are not integrated. See [WoTrus ACME integration](docs/WOTRUS_ACME_INTEGRATION.md) before configuring a real account.

### HTTP-01

- The managed domain must resolve publicly to the validation server or a reverse proxy that forwards `/.well-known/acme-challenge/` to SSLGuard.
- The ACME validation path must be reachable on TCP port 80. A custom `--http-01-port` only changes the local listener; it does not change the CA's required public port. Configure the network/proxy accordingly.
- Wildcard certificates cannot use HTTP-01.

### DNS-01 (supported providers)

- DNS-01 automation supports Cloudflare, Alibaba Cloud DNS (AliDNS), Tencent Cloud DNSPod, AWS Route 53, and DigitalOcean. See [CA and DNS provider matrix](docs/CA_PROVIDER_MATRIX.md) for the credential fields.
- A Bootstrap Admin can test DNS credentials and TXT create/delete permissions against a fully qualified domain in a zone they control. The test writes a temporary random TXT record at `_acme-challenge.<domain>` and immediately attempts cleanup; if cleanup fails, remove the exact record owner shown by SSLGuard before proceeding.
- Permission-test credentials are sent only with that request and are not persisted. Credentials submitted for actual issuance are encrypted in the Vault and reused for renewal.
- For Cloudflare, scope `Zone:Read` and `DNS:Edit` to the target zone. For every provider, use a dedicated credential with only the zone/record permissions needed; do not use root or account-owner credentials.
- Wildcard certificates require DNS-01. A successful permission test verifies the DNS API write/cleanup path, not public DNS propagation or a successful ACME challenge.

### Supported CA directory codes

The UI currently exposes Let's Encrypt, Let's Encrypt staging, ZeroSSL, Google Trust Services, Actalis, GlobalSign, DigiCert, Sectigo and SSL.com directory codes. Some CAs require EAB, specific account plans or additional approval. ZeroSSL uses its email-based EAB flow; other CAs that advertise `externalAccountRequired` must be supplied with EAB credentials. CA availability and issuance policy are controlled by the CA, not SSLGuard.

### API endpoints

All management endpoints require `Authorization: Bearer <token>`. Bootstrap Admin has full access; Operator can perform routine operations and read notification settings/delivery events; Viewer has read-only access to non-sensitive metadata. Access-token administration, audit-log reads and private-key ZIP export are Bootstrap-Admin-only. `GET /api/v1/session` returns the authenticated identity and role.

- `POST /api/v1/acme/issue` — create an asynchronous ACME issuance job.
- `POST /api/v1/acme/dns-providers/test` — Bootstrap-Admin-only DNS permission probe; creates and removes a temporary TXT record and never persists the submitted test credentials.
- `GET /api/v1/managed-certificates` — list managed certificate metadata.
- `GET /api/v1/managed-certificates/{id}` — read managed certificate metadata.
- `POST /api/v1/managed-certificates/{id}/renew` — manually trigger renewal.
- `POST /api/v1/managed-certificates/import` — import PEM certificate/private key or PFX/P12; optional `replaceId` replaces the same managed domain asset and archives the previous version.
- `GET /api/v1/managed-certificates/{id}/versions` — list archived certificate-version metadata.
- `GET /api/v1/renewal-policies` and `PUT /api/v1/managed-certificates/{id}/renewal-policy` — view and configure opt-in ACME renewal and optional Nginx auto-deployment.
- `GET/PUT /api/v1/notifications/settings`, `POST /api/v1/notifications/test` and `GET /api/v1/notifications/events` — configure and inspect SMTP/Webhook delivery.
- `GET /api/v1/managed-certificates/{id}/download` — download a ZIP containing `fullchain.pem` and `privkey.pem`.
- `GET /api/v1/session` — return the current authenticated identity and role.
- `GET/POST /api/v1/access-tokens` and `DELETE /api/v1/access-tokens/{id}` — Bootstrap-Admin-only access-token management.
- `GET /api/v1/audit-logs` — Bootstrap-Admin-only audit history.
- `GET /api/v1/jobs/{id}` — poll asynchronous task status.
- `POST /api/v1/agents/{id}/tasks` — queue the allowlisted `agent.ping` task.
- `POST /api/v1/agents/{id}/upgrade` — Bootstrap-Admin-only signed Agent upgrade using a verified release version and SHA-256 digest.
- `POST /api/v1/agents/{id}/deployments/nginx` — queue a Linux Nginx certificate deployment.
- `POST /api/v1/agent/tasks/{id}/certificate` — retrieve certificate material over mTLS using the active task lease.
- `GET /api/v1/agent-tasks` — list recent Agent task metadata and results.
- `POST /api/v1/agent/tasks/poll` — claim leased tasks using the Agent's verified mTLS identity.
- `POST /api/v1/agent/tasks/{id}/complete` — acknowledge task success or failure using the lease token.

Example issuance request:

```json
{
  "domains": ["example.com", "www.example.com"],
  "email": "admin@example.com",
  "ca": "letsencrypt-staging",
  "challenge": "http-01"
}
```

For Cloudflare DNS-01 API clients, add `"dnsProvider":"cloudflare"` and `"dnsCredentials":{"apiToken":"<token>"}`. The legacy `"dnsApiToken"` field remains supported for older clients. Never put real credentials in source control, screenshots or support logs.

See [Automation and notifications](docs/AUTOMATION_AND_NOTIFICATIONS.md) for renewal scheduling, retry behavior, SMTP and Webhook configuration.

## Agent enrollment

For the built-in self-signed control-center certificate, copy `agent-ca.crt` to the target server through a trusted channel and verify its SHA-256 fingerprint from the server startup log.

### Windows 10 / Windows Server

The Windows release ZIP includes `SSLGuard-Agent-Setup.exe`. Extract the complete ZIP and double-click this setup executable. Approve the Windows UAC prompt, then enter the control-center HTTPS URL, one-time enrollment token, Agent display name, and (when using the built-in self-signed control-center TLS certificate) the verified `agent-ca.crt` path. The installer enrolls the Agent, protects its mTLS identity, registers the `SSLGuardAgent` automatic Windows service, configures updater rollback, and starts it. No PowerShell or manual service commands are required. Do not double-click `sslguard-agent.exe` itself; it is the background service worker.

See [Windows Agent installation](docs/WINDOWS_AGENT_INSTALLATION.md) for first install, verification, upgrade and recovery steps.

The Agent reports heartbeat and polls the durable task queue over mTLS. On first poll it pins the server's Ed25519 task-signing public key in `agent.json`; every task is verified before execution. Upgrade the server before upgrading Agents: legacy Agents receive HTTP 426 and cannot claim tasks until updated. Bootstrap Admins can queue a signed Agent upgrade using a digest from the Sigstore-verified release manifest after each Agent has been manually bootstrapped once to version 0.7.0 or later. Linux and Windows use separate updater helpers with SHA-256 verification, atomic replacement, first-start confirmation, and rollback. Arbitrary shell/PowerShell execution is intentionally unsupported. See [Signed Agent task payloads](docs/AGENT_TASK_SIGNING.md) and [Secure Agent updates](docs/AGENT_UPDATES.md).

## Linux

### Center management server

~~~bash
./sslguard-server --listen 0.0.0.0:8443 --data-dir ./data --http-01-port 80
~~~

The default listener accepts IPv4 connections on all interfaces. Restrict TCP/8443 with the host/network firewall. When using the generated TLS certificate, SSLGuard includes the host name and active IPv4 addresses in its SANs; copy `agent-ca.crt` to Agents through a trusted channel. For public deployments, configure a trusted TLS certificate. For a production systemd installation, see [Linux server installation](docs/SERVER_INSTALLATION.md).

### Linux Agent (AMD64 / ARM64 / LoongArch64)

Download and extract the matching `sslguard-VERSION-linux-ARCH.tar.gz` package, then run the interactive installer as root:

~~~bash
sudo ./install-agent-linux.sh
~~~

The installer prompts for the control-center HTTPS URL, one-time enrollment token, Agent name and optional server CA certificate. It enrolls the Agent, installs the systemd service, enables automatic startup and starts it. No manual enrollment or systemctl commands are required. Supported distribution compatibility and architecture notes are in [Linux Agent installation](docs/LINUX_AGENT_INSTALLATION.md).

The Agent runs as the unprivileged `sslguard` user. When `sudo` and `visudo` are available, the installer validates a restricted sudoers allowlist for only the fixed Nginx configuration-test and reload commands. See [Nginx deployment](docs/NGINX_DEPLOYMENT.md) for deployment paths and rollback behavior.

## Data protection and backups

- `vault.key` encrypts ACME account keys, managed certificate private keys and DNS credentials. `task-signing.key` protects Agent task authenticity. **Back up both keys together with `sslguard.db` and the data directory.** Losing the Vault key makes encrypted secrets unrecoverable; losing the task-signing key prevents existing Agents from verifying queued task signatures.
- Protect backups with encryption and restrict access. Do not copy `vault.key` to the same unprotected location as a database backup.
- SSLGuard provides an offline encrypted backup/restore utility. It snapshots SQLite consistently, includes the Vault and Agent CA identity files, uses scrypt with AES-256-CTR + HMAC-SHA256 authentication, and validates encrypted ACME, certificate-version and notification secrets before completing a restore.
- Stop the SSLGuard server before creating a backup so the database and local identity files are captured from one quiescent data directory. Backup output must be outside the data directory. Restore always targets a new, non-existing directory and never overwrites existing data.
- The backup passphrase must be at least 12 bytes. Keep its passphrase file separate from the backup and restrict it to the service/operator account. Losing the passphrase makes the backup unrecoverable.
- Custom TLS certificate/key files supplied outside the data directory are not included; back them up separately.
- Downloaded ZIP files contain private keys; store and transmit them as secrets and remove temporary copies securely.

## Encrypted backup and restore

Build the backup utility:

```sh
go build -o sslguard-backup ./cmd/sslguard-backup
```

Create a strong passphrase file and protect it:

```sh
umask 077
openssl rand -base64 32 > backup.pass
chmod 600 backup.pass
```

Stop the SSLGuard server, then create a backup outside the data directory:

```sh
./sslguard-backup backup --data-dir ./data --output ./backups/sslguard-backup.enc --passphrase-file ./backup.pass
```

Restore to a new directory (the destination must not already exist):

```sh
./sslguard-backup restore --backup ./backups/sslguard-backup.enc --target-dir ./data-restored --passphrase-file ./backup.pass
```

With the server stopped, rotate the Vault key while preserving the original data directory and its logical database contents. This creates a pre-rotation backup, re-encrypts all Vault-protected database values in a new directory, builds a fresh SQLite snapshot to exclude retired ciphertext from free pages/WAL, and validates the new key before publishing that directory:

```sh
./sslguard-backup rotate-key --data-dir ./data --target-dir ./data-rotated --backup-output ./backups/pre-rotation.enc --passphrase-file ./backup.pass
```

Keep the service stopped until you have verified the rotated directory and changed its `--data-dir` setting to `./data-rotated`. Restart and verify certificate export, renewal and Agent connectivity. If acceptance fails, stop the service before switching back; changes made after cutover are not present in the original data. Keep the original directory and pre-rotation backup protected until acceptance. If the old key was compromised, rotate exposed credentials and replace affected certificates separately; a Vault rotation alone cannot revoke them. Use a trusted, private parent directory for backup and restore staging. On Windows, restrict the directory and passphrase file with NTFS ACLs.

On Windows, build with `go build -o sslguard-backup.exe ./cmd/sslguard-backup` and use the same `backup` / `restore` / `rotate-key` arguments with the executable name changed.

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
- Operator and Viewer tokens cannot administer access tokens or export private-key ZIPs; those actions require the bootstrap administrator token. Viewer cannot read notification channel settings/delivery events or audit logs; Operator can read notification settings/delivery events but audit logs remain Bootstrap-Admin-only. Authenticated authorization denials are audited without recording credentials. The console hides unauthorized controls and server-side authorization remains authoritative.

## License

MIT. See `LICENSE`.


## Scoped operator access tokens

Bootstrap administrators can create Operator or Viewer tokens with optional resource scopes:

- **agentIds**: restrict Agent inventory and Agent-targeted operations.
- **certificateIds**: restrict managed-certificate access and certificate-targeted operations.
- **domainIds**: restrict monitoring-domain inventory, discovered certificate inventory, job details, and domain probes.
- When both Agent and certificate scopes are supplied, deployment operations must match both.
- When both domain and certificate scopes are supplied, domain visibility must match both the explicit domain ID and the assigned certificate DNS names.
- An omitted scope list leaves that resource dimension unrestricted; omitting all three preserves legacy global role behavior.

Scopes are stored separately from token hashes and validated against existing resources. Domain-scoped tokens can probe only explicitly assigned domains and cannot create new domains. Private-key export and token/audit administration remain Bootstrap-Admin-only.

## Scoped Operator read isolation

Resource-scoped tokens are filtered server-side on read APIs:

- Managed certificate lists, details, and version history by certificate scope.
- Domain inventory, discovered public-certificate inventory, and job detail by domain scope and, when configured, certificate scope.
- Agent inventory by Agent scope.
- Nginx/IIS deployment history and Agent task history by the configured Agent and certificate scopes.
- Renewal policy lists and deployment targets by certificate and Agent scopes.
- Notification events by certificate scope.

Certificate renewal and renewal-policy changes require the certificate scope. Renewal-policy deployment targets must also match the token's Agent scope. Domain probing requires an explicit domain-ID assignment; scoped tokens cannot create domains or perform unrestricted ACME issuance/certificate import. Bootstrap Admin and legacy unscoped roles preserve their existing behavior.

See [Security acceptance matrix](docs/SECURITY_ACCEPTANCE.md) for the automated role, token, scope, mTLS, audit, transport-hardening, and recovery checks.

See [Sensitive operation approvals](docs/APPROVAL_WORKFLOW.md) for the Operator request and Bootstrap Admin approval workflow.


## Linux server service installation

The Linux release package includes a systemd service installer, upgrade-safe binary replacement, and an uninstaller that preserves Vault/CA/database state by default. See [Linux server installation](docs/SERVER_INSTALLATION.md).


## Windows server service installation

The Windows release package includes a native Windows Service Control Manager installer. The service runs as LocalSystem, starts automatically, preserves its existing command line during upgrades, and keeps the Vault/database/admin token on uninstall unless you explicitly request data purge. See [Windows server installation](docs/WINDOWS_SERVER_INSTALLATION.md).


## Signed releases

Version-tagged releases publish Windows/Linux packages with SHA-256 manifests, Sigstore signatures, and GitHub build-provenance attestations. See [Release and artifact verification](docs/RELEASE_PROCESS.md).


## ACME integration acceptance

CI exercises ACME account registration, real HTTP-01 challenge validation, issuance, renewal and certificate version history against Pebble. See [ACME integration acceptance](docs/ACME_INTEGRATION_TESTING.md). This does not replace production CA and customer-domain acceptance.
