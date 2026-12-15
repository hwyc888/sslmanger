# SSLGuard v0.7.0

## Release scope

SSLGuard v0.7.0 is the first versioned release candidate for the cross-platform certificate management and Agent deployment workflows.

- Windows and Linux AMD64 Server, Agent, updater-helper, and backup utility packages.
- ACME issuance and renewal, including HTTP-01, DNS-01 for Cloudflare, AliDNS, Tencent Cloud DNSPod, AWS Route 53 and DigitalOcean, and EAB-capable CA directories supported by the configured ACME client.
- PEM/PFX commercial certificate import, encrypted private-key storage, and certificate version history.
- mTLS Agent enrollment, signed task delivery, lease-bound private-key retrieval, and signed self-updates with rollback.
- Nginx and IIS certificate deployment, TLS fingerprint verification, and rollback.
- Optional scheduled renewal, SMTP STARTTLS and HTTPS Webhook notifications.
- Role-based access, scoped Operator tokens, sensitive-operation approvals, audit records, encrypted backup/restore, and Vault key rotation.
- Release packages include SHA-256 checksums, a Sigstore signature bundle for the checksum manifest, and GitHub build-provenance attestations.

## Validation

The release workflow must pass Go tests, `go vet`, UI production build, installer syntax validation, Windows/Linux AMD64 builds, Windows SCM and Agent updater rollback, Linux systemd and Agent updater rollback, real Nginx/IIS integration, Pebble ACME issuance/renewal including mandatory EAB, DNS API contract tests for Cloudflare/DigitalOcean/Route 53/Tencent DNSPod, and notification transport/outbox security tests. AliDNS remains constructor-tested only in CI.

## Explicit limitations

- This release is not declared V1.0 production-accepted.
- Production CA issuance/renewal, customer DNS/firewall reachability, real SMTP delivery, and customer Webhook delivery require operator-owned credentials and environments.
- Nginx virtual-host configuration is prepared manually; Apache/Caddy deployment is not included.
- Commercial CA vendor-specific purchase/renewal APIs are not connected; manually purchased commercial certificates are re-imported after renewal.
- Production-host acceptance on the operator's actual Linux/Nginx and Windows Server/IIS hosts, and a restore/cutover rehearsal, remain operator-owned release gates.
- The workflow currently targets AMD64; Windows PE files are not Authenticode-signed.

See [Production acceptance runbook](PRODUCTION_ACCEPTANCE.md) and [Release verification process](RELEASE_PROCESS.md) before production rollout.
