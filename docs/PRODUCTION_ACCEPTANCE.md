# Production acceptance runbook

This runbook closes the gap between automated CI acceptance and acceptance in an operator-owned environment. Record the results before calling a deployment production-ready or creating a V1.0 release candidate.

**Important:** CI uses Pebble, isolated Nginx/IIS test hosts, and test credentials. It does not prove that a customer domain, production CA account, mail provider, Webhook receiver, firewall, or target server is configured correctly. Do not mark a production gate complete based only on CI.

## 1. Release and environment baseline

- [ ] Confirm the target release commit is merged into `main` and the main-branch GitHub Actions run is green.
- [ ] Record the Server and Agent versions, OS versions, database location, and intended deployment targets.
- [ ] Use a dedicated staging domain and isolated staging hosts for first acceptance. Do not test rollback or invalid certificates against a production site.
- [ ] Confirm inbound/outbound firewall rules, DNS ownership, time synchronization, and the control-center TLS endpoint.
- [ ] Run `sslguard-server --check-config` with the effective service arguments. Linux systemd runs it automatically before startup; the Windows Server installer runs it before service replacement.
- [ ] Confirm the control-center data directory, `vault.key`, Agent CA private key, bootstrap administrator token, and backup passphrases are protected.
- [ ] Create and verify an encrypted backup before the first production onboarding or migration.

Record only non-secret evidence. Never attach bearer tokens, EAB HMAC values, DNS API tokens, SMTP passwords, Webhook bearer tokens, private keys, or PFX passwords to tickets or acceptance reports.

## 2. ACME and commercial certificate acceptance

### ACME staging

- [ ] Select a domain the operator controls and confirm its public DNS records.
- [ ] For HTTP-01, confirm the CA validation path can reach TCP port 80 on the SSLGuard challenge responder or the configured reverse proxy. A custom local `--http-01-port` does not change the CA's public port requirement.
- [ ] For DNS-01, select one of the supported providers: Cloudflare, Alibaba Cloud DNS (AliDNS), Tencent Cloud DNSPod, AWS Route 53, or DigitalOcean. Use a dedicated credential limited to target-zone discovery/read and TXT-record create/delete permissions; for Cloudflare, scope `Zone:Read` and `DNS:Edit` to the target zone. Do not use root or account-owner credentials.
- [ ] As Bootstrap Admin, run the DNS permission test against a fully qualified domain in a zone you control. Confirm the temporary random `_acme-challenge.<domain>` TXT record is created and removed. If cleanup fails, manually remove the exact record owner reported by SSLGuard before continuing.
- [ ] Treat the permission test as an API permission check only; it does not prove public DNS propagation or successful ACME validation. Continue with a staging issuance and renewal test.
- [ ] Confirm permission-test credentials are not persisted. For actual certificate issuance, verify DNS credentials are encrypted in the Vault and reused for renewal.

#### Cloudflare first-provider acceptance

- [ ] Create a dedicated Cloudflare API Token with `Zone:Read` and `DNS:Edit` permissions, scoped to the single staging zone under **Zone Resources**. Do not use the Global API Key or an account-wide token.
- [ ] In SSLGuard, select Cloudflare and enter the token only in the DNS credential field. Use a fully qualified hostname inside the selected zone for the permission test.
- [ ] Confirm the test reports TXT creation and removal. In the Cloudflare DNS dashboard, verify that no temporary `_acme-challenge` TXT record remains.
- [ ] Request a wildcard staging certificate for the same zone (for example, `*.staging.example.com`). Confirm the certificate SAN, issuance result, and that the challenge TXT record is removed after validation.
- [ ] Trigger renewal and confirm the same managed certificate ID is retained, a new certificate version is recorded, and the stored DNS credential is reused without re-entering the token.
- [ ] Verify that the token is absent from API responses, audit events, application logs, and screenshots. If SSLGuard reports cleanup pending, inspect and remove only the exact TXT record owner reported by the application before retrying.


#### Repeatable Cloudflare live staging workflow

- [ ] In GitHub repository settings, create or configure the **cloudflare-staging** Actions environment. Add `CLOUDFLARE_API_TOKEN` as an environment secret and `CLOUDFLARE_TEST_ZONE` plus `ACME_CONTACT_EMAIL` as environment variables. Require reviewer approval for this environment if the repository's release policy requires it.
- [ ] Use a dedicated Cloudflare API Token with only `Zone:Read` and `DNS:Edit`, scoped to the single staging zone. Set `CLOUDFLARE_TEST_ZONE` to the zone name (for example, `staging.example.com`), not a wildcard or hostname.
- [ ] From the `main` branch, manually run **Cloudflare live DNS-01 acceptance** and explicitly confirm live DNS writes. The workflow is manual-only and refuses to run from other branches.
- [ ] Confirm the run passes the real Cloudflare permission probe, creates and removes TXT records for a random isolated subdomain, obtains a Let's Encrypt **Staging** wildcard certificate, renews it using the encrypted stored token without re-entering credentials, preserves the managed certificate ID, records the previous certificate version, and verifies that no challenge TXT record remains.
- [ ] Keep the workflow URL and run number as non-secret acceptance evidence. Never copy the API token into workflow inputs, command-line arguments, logs, or artifacts.

The workflow uses the real Cloudflare API and public DNS but only the Let's Encrypt Staging directory. It creates two staging certificate orders and temporary TXT records under a random subdomain of the configured zone. It does not issue a production certificate, deploy to a customer IIS/Nginx host, or replace the manual acceptance steps for the actual SSLGuard server and Agent. A successful run is evidence for the Cloudflare DNS-01 adapter and ACME staging renewal path only.

A successful Cloudflare permission test confirms the selected token can perform the required DNS API operations for that zone. It does not prove public DNS propagation, ACME validation, or production CA eligibility; the wildcard staging issuance and renewal checks above cover those separate steps.

#### DigitalOcean and Route 53 staging acceptance

- [ ] For DigitalOcean, create a dedicated API token with only the domain read/write access required for DNS record management. Enter it only in the DigitalOcean credential field in SSLGuard.
- [ ] Run the DNS permission test against a fully qualified hostname in the selected DigitalOcean domain. Confirm the temporary TXT record is created and removed in the DigitalOcean control panel.
- [ ] For Route 53, create a dedicated IAM identity restricted to the selected hosted zone. Allow only the required `route53:ListResourceRecordSets`, `route53:ChangeResourceRecordSets`, and `route53:GetChange` actions on that zone; configure the Hosted Zone ID in SSLGuard.
- [ ] Run the Route 53 permission test and verify that the temporary TXT record is removed. Do not grant account-wide Route 53 write access for this test.
- [ ] For each provider, request a wildcard staging certificate, verify its SAN and issuer, then trigger renewal and confirm the same managed certificate ID is retained and a new certificate version is recorded.
- [ ] Verify API tokens, AWS secret keys, and session tokens are absent from API responses, audit events, application logs, and screenshots. Confirm DNS credentials are encrypted in the Vault and reused for renewal without re-entry.

The DigitalOcean and Route 53 API-contract tests use local HTTP stubs. They validate request shape and error handling but do not prove access to a live account, public DNS propagation, or successful ACME validation.

#### AliDNS and Tencent Cloud DNSPod staging acceptance

- [ ] For AliDNS, create a dedicated RAM user/access key limited to `alidns:DescribeDomains`, `alidns:DescribeDomainRecords`, `alidns:AddDomainRecord`, and `alidns:DeleteDomainRecord` for the staging DNS zone. Configure AccessKey ID, AccessKey Secret, and the intended region in SSLGuard.
- [ ] Run the AliDNS DNS permission test against a fully qualified hostname in that zone. Confirm the temporary TXT record appears and is removed in the Alibaba Cloud DNS console.
- [ ] For Tencent Cloud DNSPod, create a dedicated CAM identity limited to `dnspod:DescribeDomainList`, `dnspod:DescribeRecordList`, `dnspod:CreateRecord`, and `dnspod:DeleteRecord` for the staging domain. Configure SecretId, SecretKey, and region in SSLGuard.
- [ ] Run the Tencent Cloud DNSPod permission test. Confirm the TXT record is created and removed in the DNSPod console.
- [ ] For both providers, issue a wildcard staging certificate and verify SANs, issuer, DNS cleanup, then trigger renewal and confirm the managed certificate ID remains stable while a new version is recorded.
- [ ] Verify AccessKey/SecretKey/SecretId/SessionToken values are absent from API responses, audit events, application logs, and screenshots; confirm the encrypted DNS credentials are reused for renewal without re-entry.

The Tencent Cloud DNSPod adapter API-contract tests use a local HTTP stub and verify TC3 request signing, TXT create/delete, and `UnauthorizedOperation` handling. AliDNS currently has constructor-level CI coverage only; the live staging checks above remain mandatory. Neither local API stubs nor constructor tests prove production account permissions, public DNS propagation, or successful ACME validation.



- [ ] Issue a staging certificate and confirm the SAN set, issuer, serial number, fingerprint, validity dates, and certificate/private-key match.
- [ ] Confirm the ACME account key and certificate private keys are encrypted at rest in the local Vault, ordinary metadata APIs do not return private-key material, and private-key ZIP export remains Bootstrap-Admin-only.
- [ ] Trigger a staging renewal and verify that the managed certificate ID remains stable and the previous certificate version is retained.
- [ ] If the CA requires External Account Binding, use provider-issued EAB credentials and verify initial account registration plus a later renewal using the persisted account.

Pebble CI verifies RFC 8555 account registration, HTTP-01 validation, issuance, encrypted persistence, renewal, version history, and a separate mandatory-EAB profile. Pebble test EAB values are public fixtures and must never be used with a production CA.

### Production CA

- [ ] After staging passes, repeat issuance with the authorized production CA account and the operator-owned domain.
- [ ] Confirm the production certificate chain is trusted by the intended clients and contains every required hostname.
- [ ] Confirm the CA's account, rate-limit, validation, renewal, and revocation policies are understood.
- [ ] Enable automatic renewal only after the production renewal window and recovery process are agreed.
- [ ] Confirm a successful production renewal creates a version snapshot and the expected deployment tasks are queued.

**Commercial CA boundary:** SSLGuard can import and manage manually purchased PEM/PFX certificates, validate their private keys, preserve versions, and deploy them. Provider-specific commercial CA purchase/renewal APIs are not connected. Manually imported certificates are not automatically renewed; they must be renewed with the provider and re-imported.

## 3. SMTP and Webhook acceptance

### SMTP

- [ ] Configure a real SMTP hostname, port, sender, and recipient list.
- [ ] Confirm the provider advertises STARTTLS. SSLGuard requires STARTTLS; implicit-TLS-only SMTP on port 465 is not supported in this release.
- [ ] Configure authentication only when required and confirm the password is stored in the Vault.
- [ ] Send a test notification from the console and confirm delivery at the intended mailbox.
- [ ] Trigger a staging expiry or renewal event and verify the expected message, deduplication, and retry behavior.

### Webhook

- [ ] Configure an HTTPS endpoint controlled by the operator.
- [ ] Add a Bearer token only if the receiver requires it; verify that the settings API never returns the token.
- [ ] Send a test notification and confirm the receiver processes the event.
- [ ] Confirm the receiver honors the `Idempotency-Key` header because delivery is at-least-once and retries can produce duplicates.
- [ ] Exercise a controlled receiver failure in staging and verify bounded retry behavior and the final delivery event.

Record provider response codes and event IDs, but redact authorization headers and credentials.

CI also verifies that SMTP passwords and Webhook tokens are encrypted at rest and omitted from public settings, delivery errors redact configured credentials, SMTP sends no credentials or message before STARTTLS, and Webhook redirects cannot downgrade from HTTPS to HTTP. Notification outbox tests verify duplicate-event suppression, a stable idempotency key across retries, and the retry-delay schedule. These are local transport/security regression tests, not proof of delivery through a real mail provider or production receiver.


## 4. Linux Nginx deployment acceptance

- [ ] Use a real Linux host with systemd and the supported Nginx service named `nginx`.
- [ ] Install the Agent and verify that it runs as the unprivileged `sslguard` user.
- [ ] Verify the sudoers allowlist permits only the documented Nginx configuration-test and reload commands.
- [ ] Prepare the Nginx virtual host manually with the fixed SSLGuard certificate and key paths. SSLGuard does not edit Nginx virtual-host configuration.
- [ ] Enroll the Agent over mTLS and verify its heartbeat and task polling.
- [ ] Deploy a certificate whose chain is trusted by the host's normal TLS trust store; staging or otherwise untrusted certificates fail normal TLS verification.
- [ ] Verify `nginx -t`, service reload, served SNI hostname, and live leaf-certificate SHA-256 fingerprint.
- [ ] On an isolated staging host, attempt a deployment with an untrusted replacement and verify that the Agent restores the previous files and reloads the previous certificate.
- [ ] Review deployment history, rollback result, backup location, and file permissions.
- [ ] Manually bootstrap the staging Linux Agent to version 0.7.0 or later with the platform installer; verify the existing Agent ID, mTLS identity, server CA, and pinned task-signing key are preserved.
- [ ] Verify the Sigstore checksum-manifest signature and build provenance for the standalone Linux Agent asset, then queue an upgrade using its manifest SHA-256.
- [ ] Confirm the Agent reports the new version while retaining the same Agent ID, mTLS identity, server CA trust, and pinned task-signing key.
- [ ] On a disposable Linux/systemd host, run `sudo sh scripts/test-agent-updater-linux.sh /path/to/sslguard-agent-updater`; verify the failed first start restores the previous executable and the service returns to active.
- [ ] In staging, block control-center connectivity during the first startup of a test update and verify the systemd startup hook restores the previous executable.

The Nginx integration has hosted CI coverage, including a real Nginx instance and the unprivileged Agent/sudoers/systemd path. The operator must still validate its actual host, firewall, virtual host, trust store, and service policy.

## 5. Windows IIS deployment acceptance

- [ ] Use Windows Server 2019 or newer with IIS and IIS Management Tools installed.
- [ ] Confirm the Windows Agent service runs as LocalSystem.
- [ ] Pre-create the exact IIS site and HTTPS hostname/port binding. Enable SNI for host-header bindings.
- [ ] Enroll the Agent over mTLS and verify heartbeat and task polling.
- [ ] Deploy a certificate trusted by the target Windows host and verify the LocalMachine\My import, exact binding association, SNI flag, and served TLS fingerprint.
- [ ] On an isolated staging site, attempt an untrusted replacement and verify that the previous certificate hash, store, and SSL flags are restored.
- [ ] Review deployment history and certificate-store retention. Rollback intentionally does not delete a certificate that may be shared by another binding or service.
- [ ] Manually bootstrap the staging Windows Agent to version 0.7.0 or later with the platform installer; verify the existing Agent ID, mTLS identity, server CA, and pinned task-signing key are preserved.
- [ ] Verify the Sigstore checksum-manifest signature and build provenance for the standalone Windows Agent asset, then queue an upgrade using its manifest SHA-256.
- [ ] Confirm the Agent reports the new version while retaining the same Agent ID, mTLS identity, server CA trust, and pinned task-signing key.
- [ ] In staging, prevent the updated Agent from completing its first authenticated heartbeat and verify the detached updater restores and restarts the previous executable.

CI exercises real IIS PFX import, SNI binding, TLS verification, untrusted-certificate rejection, and rollback on a Windows Server runner. Repeat the workflow on the exact production Windows Server/IIS version and configuration before rollout.

## 6. Backup, restore, and Vault rotation

- [ ] Stop the SSLGuard Server before creating an offline backup.
- [ ] Store the encrypted backup outside the data directory and keep the passphrase file separate.
- [ ] Confirm the backup includes the SQLite database, `vault.key`, `task-signing.key`, Agent CA identity files, and Vault-encrypted records; verify that restore preserves the task-signing key so already pinned Agents continue to trust the server.
- [ ] Restore to a new, non-existing directory. Do not restore over the live data directory.
- [ ] Verify backup output is rejected if a symlink alias would place it inside the real data directory.
- [ ] Verify restore rejects path-traversal archive entries and invalid encrypted approval payloads without publishing a target directory.
- [ ] Start a staging instance against the restored directory and verify database integrity, certificate metadata, private-key export, ACME account use, and Agent identity continuity.
- [ ] For Vault rotation, create and retain the pre-rotation backup, rotate into a separate new data directory, validate the new key, and verify certificate export/renewal and Agent connectivity before cutover.
- [ ] Keep the original data directory and pre-rotation backup protected until post-cutover acceptance is complete.

Never delete the original directory or backup as part of the acceptance test. Losing `vault.key` or the backup passphrase makes protected secrets unrecoverable.

## 7. Security, RBAC, and approvals

- [ ] Verify Bootstrap Admin, Operator, and Viewer behavior using separate test tokens.
- [ ] Confirm Viewer is read-only and cannot access Bootstrap-Admin-only token administration, audit logs, or private-key export.
- [ ] Create a scoped Operator token and verify allowed Agent/certificate/domain operations.
- [ ] Verify an out-of-scope `agent.ping` request returns HTTP 403 and writes an audit denial without disclosing whether an unknown Agent ID exists.
- [ ] Submit a sensitive Operator action and verify it remains pending until Bootstrap Admin approval; test both approval and rejection in staging.
- [ ] Verify revoked/expired requester tokens cannot execute pending approvals.
- [ ] Verify only Bootstrap Admin can run the DNS permission test; Operator can submit an issuance request but cannot perform the live DNS write test. Confirm the audit event records provider/domain/outcome only and never credentials.
- [ ] Inspect audit logs and confirm they contain actor, resource identifiers, and outcomes but no credentials, raw tokens, private keys, EAB secrets, or PFX passwords.
- [ ] Verify direct SQL UPDATE, DELETE, and INSERT OR REPLACE attempts against existing audit records are rejected while new audit entries can still be appended.
- [ ] Protect the database file and data directory: SQLite append-only triggers guard normal database writes but are not cryptographic tamper evidence against an administrator who can replace the database or drop its triggers.

See `SECURITY_ACCEPTANCE.md`, `SCOPED_ACCESS_TOKENS.md`, and `APPROVAL_WORKFLOW.md` for the automated policy and recovery coverage.

## 8. Evidence and release gate

Record each gate as **Pass**, **Fail**, or **Not run** with the environment, software version, date, operator, and a link to sanitized evidence. Do not mark a gate Pass based on a source-code review alone.

| Acceptance area | Automated CI evidence | Operator-owned production evidence |
|---|---|---|
| Go tests, Vet, UI build, Windows/Linux builds | Required CI jobs | Main-branch CI run |
| RBAC, scopes, approvals, audit, backup/rotation tests | Security and package tests | Role/scope checks against intended operating policy |
| ACME and EAB | Pebble issuance/renewal and mandatory-EAB profiles | Authorized production CA account and controlled domain |
| DNS-01 provider permissions | Provider construction, temporary TXT create/cleanup, cleanup-failure reporting, role enforcement and credential-redaction tests | Live permission test and staging issuance/renewal for each provider on operator-owned zones |
| Linux Nginx | Real Nginx and rollback smoke tests | Actual Linux host, vhost, firewall, trust store |
| Windows IIS | Real IIS PFX/SNI/rollback smoke test | Actual target Windows Server/IIS environment |
| SMTP and Webhook | Code-path and unit coverage | Real mail provider and receiving HTTPS endpoint |
| Backup and restore | Automated integrity and Vault tests | Operator backup, restore, and cutover rehearsal |

A V1.0 release candidate must not be declared production-accepted until every gate required by its release scope has operator-owned evidence. If a gate cannot be run, document it as pending and narrow the release claims accordingly.

Follow `RELEASE_PROCESS.md` for version updates, annotated tags, Sigstore checksum verification, and GitHub build-provenance attestations.
