# Security acceptance matrix

This document records the automated security checks required before treating the RBAC and recovery foundation as production-ready. These tests validate API boundaries; UI visibility is not considered an authorization control.

| Security area | Acceptance condition | Automated coverage |
|---|---|---|
| Authentication lifecycle | Invalid, expired, and revoked access tokens are rejected; active tokens and Bootstrap Admin authenticate. | server token-lifecycle acceptance test; storage token lifecycle tests |
| Role boundaries | Viewer is read-only; Operator and Viewer cannot access Bootstrap-Admin-only token, audit, or private-key control-plane routes. | server role and control-plane acceptance tests |
| Token confidentiality | Raw tokens are returned only at creation; token lists and audit records do not expose raw tokens or hashes. | server control-plane and audit-redaction tests |
| Resource authorization | Agent-scoped `agent.ping` task creation and Agent, managed-certificate, and domain resource access are restricted to assigned scopes; combined deployment scopes are enforced at API boundaries. | server scoped Agent-task, deployment/read/domain tests |
| Domain probing | A scoped Operator can probe only an explicitly assigned domain; out-of-scope and unknown IDs are denied without disclosing domain existence. | server domain-scope acceptance test |
| Sensitive operation approvals | Operator mutations that issue/import/renew certificates, deploy/retry, change renewal or notification policy, or create Agent enrollment tokens are held for Bootstrap Admin review; request payloads are Vault-encrypted and cleared after review/expiry. | server approval lifecycle and Vault payload confidentiality tests |
| Approval recovery and rotation | Expired and interrupted approval executions cannot be replayed; pending encrypted approval payloads survive backup/restore and are re-encrypted during Vault rotation. | storage approval expiry tests; backup and rotation package tests |
| Agent identity and task delivery | Agent task delivery requires verified mTLS identity, a valid lease-bound delivery token, and a valid Ed25519 signature bound to task ID, Agent ID, kind, payload and creation time; older Agents cannot claim tasks without advertising the signing protocol. | server Agent task, storage migration/backfill, security signature and Agent client pinning/tamper tests |
| Agent self-upgrade | Only Bootstrap Admin can queue an upgrade; the signed task binds the strict release version and SHA-256 digest. Agents accept only fixed GitHub HTTPS release assets, verify the binary digest/version, and roll back an unconfirmed replacement. | server authorization/version/digest tests, Agent signed-update and redirect tests, Linux updater filesystem rollback tests, hosted Linux systemd startup rollback smoke, and hosted Windows SCM failure-command plus watchdog timeout rollback smokes; full authenticated download/upgrade and operator-owned production-host acceptance remain pending |
| Audit integrity | Sensitive actions, high-sensitivity administrative reads (access-token inventory, approval queue, audit logs, notification settings/events, Agent inventory, task/deployment history, renewal policies, and managed-certificate inventory/details/version history), authorization denials, successful Agent task leases, task-signature rejections, and Agent upgrade queue/completion outcomes are attributed to the authenticated actor; audit records contain outcomes and identifiers, not credentials or key material. | server audit and sensitive-read acceptance tests, Agent task delivery, and Agent upgrade acceptance tests |
| Transport/browser hardening | Security headers are present on successful, health, and unauthorized responses. | server security-header acceptance test |
| Workflow supply-chain integrity | Third-party GitHub Actions are pinned to immutable full commit SHAs; Pebble test containers are pinned to immutable SHA-256 digests; Dependabot monitors action updates; checkout steps do not persist the read-only GitHub token into the workspace. | reviewed workflow refs, pinned GHCR image digests, checkout configuration, and `.github/dependabot.yml` |
| Workflow evidence retention | Cleanup runs only after every acceptance job, including release signing, passes and removes only older successful `push` runs on `main`; pull-request runs, tag/release runs, and failed main-branch runs remain available for troubleshooting and audit. | `retain-builds` dependencies, event/ref guard, main-branch run filter, and retention job logs |
| Release signing | The pinned Cosign installer is exercised in CI by signing and verifying a local checksum manifest with an ephemeral key; release publication depends on this smoke test. | `release-signing-smoke` installer, `sign-blob`, `verify-blob`, and `publish-release` dependency |
| Recovery | Backup/restore preserves data and validates integrity; Vault rotation re-encrypts protected secrets and validates the new key without changing logical contents. | backup and rotation package tests |
| DNS provider permission testing | Only Bootstrap Admin can perform real DNS TXT writes; submitted credentials are not persisted, returned, or recorded in audit events; cleanup is attempted even when publication fails. | server Bootstrap-Admin-only and audit-redaction tests; DNS provider create/cleanup and cleanup-failure tests |
| Input/network hardening | Domain probing validates host/port targets and blocks disallowed private-network destinations; large certificate imports remain bounded. | certprobe and handler payload tests |

## Required CI checks

Run from the repository root:

~~~sh
go test ./...
go vet ./...
cd ui && npm ci && npm run build
~~~

The GitHub Actions workflow also cross-builds Windows AMD64 and Linux AMD64 artifacts. Passing automated tests does not replace live acceptance on a real Windows/IIS host, Linux/Nginx host, user-owned ACME domain, SMTP server, or webhook endpoint.
