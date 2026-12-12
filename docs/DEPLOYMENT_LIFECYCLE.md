# SSLGuard deployment lifecycle

SSLGuard records every Nginx and IIS deployment as an Agent task. A deployment task moves through:

- `queued`: created by a manual deployment or automatic renewal.
- `leased`: claimed by the target Agent under its mTLS identity and task lease.
- `succeeded`: the Agent completed deployment and its configured TLS fingerprint verification.
- `failed`: deployment, verification or the bounded task lease attempts failed.

The task history retains the original payload metadata, result JSON, error, attempt count, timestamps and retry relationship. Certificate private keys are not stored in deployment task payloads; the Agent fetches them separately under its active mTLS task lease.

## API

Both endpoints require an administrator token.

### List deployment history

```http
GET /api/v1/deployments?limit=100
Authorization: Bearer <admin-token>
```

Returns the most recent Nginx/IIS deployment tasks and a status count for the returned history window. Each item includes the certificate ID, Agent ID, target metadata, status, attempts, result, error, completion time, and optional retry lineage.

### Retry one failed target

```http
POST /api/v1/deployments/{task-id}/retry
Authorization: Bearer <admin-token>
Content-Type: application/json

{}
```

A retry is accepted only when:

1. The original task is a failed `nginx.deploy` or `iis.deploy` task.
2. The Agent still exists and has the correct operating system.
3. The managed certificate is still active, currently valid and covers the requested hostname.
4. The stored deployment target remains valid.

A retry creates a new queued task with a fresh ID and attempt budget. The original failed task is not overwritten. The SQLite `agent_task_retries` relation prevents creating two retries from the same task; after a retry fails, retry the latest failed task in that chain.

Retrying a deployment does not renew or replace the certificate. It reuses the current certificate associated with the original task and obtains its private key through the existing mTLS/lease-protected certificate endpoint.

## Per-certificate status

The console groups deployment history by certificate and deployment target. For a target with retries, its latest task determines the current target status; older failed attempts remain visible in the detailed history. This prevents an old failed task from making a successfully retried target appear failed.

A successful task must include a successful TLS verification result from the Agent. A queued or leased task is not counted as deployed. A certificate renewal can succeed even if one or more deployment targets fail; those targets can be retried independently without repeating ACME issuance.

## Operational limitations

- The console displays the most recent 100 deployment tasks by default. The API accepts a limit up to 200.
- Deployment task history is stored in the same SQLite database and included in the normal encrypted backup.
- The current status is based on the latest task for each configured target, not an active network probe. A later external change to a server binding is not detected until another verification or deployment.
- Real Nginx and Windows IIS host acceptance remains required before production rollout.
