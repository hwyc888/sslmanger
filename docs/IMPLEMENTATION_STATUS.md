# SSLGuard implementation status

Baseline: SSLGuard Software Development Technical Specification, V1.0.

| Phase | Scope | Current status |
|---|---|---|
| 0 | Repository, build and project baseline | Foundation implemented; CI builds Windows/Linux and runs tests/vet/UI build. |
| 1 | Domain registration and public certificate monitoring | Implemented foundation: asynchronous TLS probing, metadata and SSRF restrictions. |
| 2 | ACME, DNS providers and certificate import | PEM/CRT/KEY and PFX/P12 import, certificate/key/domain validation, encrypted key storage, stable-ID replacement, and transactional version snapshots on manual replacement and ACME renewal. History metadata API and UI are available. Provider-specific commercial CA APIs remain unconnected. Live CA issuance has not yet been verified against a user-owned domain. |
| 3 | Windows/Linux Agent registration, mTLS and task queue | Durable SQLite queue, mTLS-bound leasing, per-lease tokens, expiry retries, bounded attempts, completion acknowledgements, `agent.ping` and lease-protected certificate retrieval implemented. |
| 4 | Nginx/IIS deployment, verification and rollback | First Linux Nginx implementation added: metadata-only queue, mTLS/lease-protected certificate delivery, fixed-path file deployment, backups, `nginx -t`, reload, live TLS fingerprint verification and rollback. Live host acceptance remains pending; IIS/Apache/Caddy are not implemented. |
| 5 | Automated renewal and notifications | Opt-in ACME scheduler (5-minute scan, 1–90 day threshold, SQLite lease/deduplication, 1h/6h/12h/24h retry backoff), optional post-renewal Linux Nginx task queue, encrypted SMTP STARTTLS/HTTPS Webhook settings, deduplicated expiry/renewal events and bounded notification retries implemented. Real CA/mail/webhook production acceptance remains pending. Manual commercial certificates are excluded from automatic renewal. |
| 6 | Full RBAC, security hardening and recovery tests | Partial: bootstrap administrator plus expiring/revocable operator and viewer tokens; authenticated session identity and an admin-only UI for token creation/revocation and audit-log viewing are implemented. Viewer controls are read-only; access-token administration and private-key ZIP export require the bootstrap administrator. Comprehensive audit coverage beyond token lifecycle, fine-grained per-resource authorization, key rotation, encrypted backup/restore and the full security acceptance suite remain. |
| 7 | Release packages and installation workflows | CI cross-builds Windows/Linux AMD64 artifacts; signed installers, upgrade/uninstall and full deployment validation remain. |

Do not mark a phase complete until its acceptance tests in the technical specification pass. A successful compile does not prove live CA issuance, service deployment or rollback behavior.
