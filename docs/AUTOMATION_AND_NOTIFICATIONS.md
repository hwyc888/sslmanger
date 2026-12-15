# SSLGuard 0.7.0 automation and notifications

## Automatic renewal

The scheduler runs inside the control-center process every five minutes. It uses SQLite-backed renewal policies and leases so a restart does not lose the policy and overlapping scheduler ticks do not claim the same certificate.

Automatic renewal is opt-in per certificate:

1. Open **自动续期** in the management console.
2. Select an active ACME-managed certificate.
3. Enable automatic renewal.
4. Set the renewal window (1–90 days; default 30).
5. Save the policy.

Manually imported commercial certificates (`ca: manual`) are excluded. They must be renewed/reissued through the commercial CA and imported as a replacement. A CA vendor-specific purchase/renewal API is not connected in this release.

### Retry behavior

Failed ACME renewal attempts are retried after 1 hour, 6 hours, 12 hours and then every 24 hours. The next retry time, last attempt, last success, failure count and last error are persisted in SQLite. A successful ACME renewal creates a certificate version snapshot through the existing managed-certificate storage path.

The scheduler creates an `acme_auto_renew` job for each claimed renewal. The job remains visible through the existing job API. The renewal policy is only enabled after an administrator saves it; existing certificates are not silently enrolled.

## Automatic Nginx deployment after renewal

Automatic deployment is optional and can be enabled only with automatic renewal:

1. Select a registered Linux Agent.
2. Enter a concrete hostname covered by the certificate (not a wildcard pattern).
3. Set the TLS verification address and port.
4. Save the policy.

After a successful scheduled renewal, SSLGuard queues the existing allowlisted `nginx.deploy` task for that Agent. The Agent still performs its own file backup, fixed-path replacement, `nginx -t`, service reload and live TLS fingerprint verification. The scheduler reports that the task was queued; the Agent task queue is the source of truth for the eventual deployment result.

The Nginx virtual host must already reference the SSLGuard-managed certificate paths described in `NGINX_DEPLOYMENT.md`. Automatic renewal does not rewrite Nginx configuration.

## SMTP and Webhook notifications

Open **告警通知** in the management console.

### SMTP

- Use a hostname without a scheme or port.
- The default port is 587.
- STARTTLS is mandatory. SSLGuard refuses SMTP servers that do not advertise STARTTLS.
- Provide sender and one or more recipient addresses.
- Username/password authentication is optional; if a username is supplied, a password is required.
- Leave the password field blank to preserve the saved password. Clear the SMTP host to remove the SMTP configuration.

Implicit-TLS-only SMTP endpoints on port 465 are not supported in this release.

### Webhook

- The URL must use HTTPS.
- An optional Bearer token is sent in the `Authorization` header.
- Each delivery includes an `Idempotency-Key` header so receivers can deduplicate retries.
- Redirects are limited and cannot downgrade to HTTP.

SMTP passwords and Webhook Bearer tokens are encrypted using the local AES-256-GCM Vault. The settings API returns only boolean indicators that a secret is configured; it never returns the secret value.

### Event types

- Certificate expiry: one notification stage per certificate fingerprint at 30, 15, 7, 3, 1 days and when expired.
- Automatic renewal succeeded.
- Automatic renewal failed.
- Automatic Nginx deployment task queued or failed to queue.
- Manual test notification.

Expiry and renewal events are stored in SQLite with deduplication keys. Failed deliveries are retried after 15 minutes, 1 hour, 6 hours, then every 24 hours, and stop after 10 attempts. Delivery is at-least-once: a channel that accepted a message before another channel failed may receive a duplicate on retry. Webhook receivers should honor the stable Idempotency-Key reused across retries. Delivery errors redact configured SMTP usernames/passwords and Webhook tokens before they are written to the outbox or application logs.

## Operational notes

- The scheduler requires the SSLGuard control-center process to remain running. It starts automatically with the server and stops on graceful shutdown.
- The first scheduler scan runs shortly after startup; subsequent scans run every five minutes.
- Notification delivery requires the operator to configure and enable at least one channel.
- Test SMTP/Webhook delivery with the console's **发送测试通知** action before enabling operational alerts.
- The current CI validates code paths and local tests. Production ACME renewal, SMTP provider compatibility and the receiving Webhook endpoint must be tested in the operator's environment.
