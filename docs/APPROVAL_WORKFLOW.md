# Sensitive operation approvals

SSLGuard uses a two-person workflow for sensitive Operator actions. Operators may submit an operation request, but the operation is not executed until a Bootstrap Admin approves it. Viewers remain read-only. Bootstrap Admin actions continue to execute directly.

## Covered actions

- ACME certificate issuance.
- Manual PEM/PFX certificate import and replacement.
- Manual ACME renewal.
- Nginx and IIS deployment creation and failed deployment retry.
- Renewal-policy changes, including automatic deployment targets.
- SMTP/Webhook notification-setting changes.
- One-time Agent enrollment-token creation.

Domain monitoring registration/probing, Agent connectivity checks, and notification test sends are not approval-gated in this increment.

## Lifecycle

1. An Operator submits the normal action through the API or console. Existing role and resource-scope checks run before an approval is created.
2. SSLGuard creates a pending request with a 24-hour expiry. The request summary contains resource identifiers and non-secret context.
3. The complete action payload is encrypted with the local Vault key. This includes DNS API tokens, ACME EAB credentials, imported private keys/PFX passwords, and notification credentials.
4. Bootstrap Admin reviews the request and either rejects it or approves it. Approval immediately executes the original action through the existing server handler, so normal validation runs again.
5. The request records the decision, execution result, reviewer, and audit event. Encrypted action payloads are cleared after approval, rejection, execution failure, or expiry.

Only Bootstrap Admin can approve or reject. Operators can list only their own requests; Bootstrap Admin can list all requests. A request cannot be approved if the originating Operator token has been revoked or expired. The approval action is claimed once to prevent concurrent execution. An execution left in processing for more than two hours is marked failed with an instruction to inspect resources before submitting a new request; SSLGuard does not automatically replay an operation whose outcome may be uncertain.

## API

- GET /api/v1/approvals: list all requests for Bootstrap Admin, or only the caller's requests for an Operator.
- POST /api/v1/approvals/{id}/approve: Bootstrap-Admin-only approval and execution.
- POST /api/v1/approvals/{id}/reject: Bootstrap-Admin-only rejection; optional comment is limited to 500 characters.

The original action endpoints return HTTP 202 and an approval object when called by an Operator. Bootstrap Admin calls those endpoints directly and does not need an approval.

## Secret handling and recovery

Approval payloads are never returned by list/read APIs and are not written to audit logs. The payload is encrypted using a purpose bound to the approval ID. After the decision or expiry, the encrypted payload is blanked so secrets are not retained in approval history.

Backup validation checks active approval payloads. Vault key rotation re-encrypts pending/processing approval payloads and validates them under the new key. Completed approval metadata remains in the database for audit history, without the original action payload.
