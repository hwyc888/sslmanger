# Scoped operator access tokens

Bootstrap administrators can issue Operator or Viewer tokens with optional resource scopes. Scope assignments are stored in SQLite separately from the token hash.

## Resource scopes

- `agentIds`: the registered Agents this token may deploy to.
- `certificateIds`: the managed certificates this token may deploy.

If both lists are non-empty, both conditions must match. If only one list is provided, only that dimension is restricted. If both lists are omitted or empty, the token keeps the existing global role permissions for backward compatibility.

A scope can contain at most 100 resource IDs. The token creation API validates that every referenced Agent and managed certificate exists.

## API

Bootstrap Admin creates a token with optional scope arrays:

```http
POST /api/v1/access-tokens
Authorization: Bearer <bootstrap-admin-token>
Content-Type: application/json

{
  "name": "IIS Production Operator",
  "role": "operator",
  "expiresInDays": 90,
  "agentIds": ["windows-agent-id"],
  "certificateIds": ["managed-certificate-id"]
}
```

The raw token is returned only once. The list endpoint returns scope metadata but never the token or token hash.

## Enforced operations

The server checks scopes for:

- Manual Nginx deployment task creation.
- Manual IIS deployment task creation.
- Retry of a failed Nginx/IIS deployment task.

When both Agent and certificate scopes are set, both must match. A denied request returns HTTP 403 and creates an `access.denied` audit event with result `deployment_scope_denied`.

The Bootstrap Admin role bypasses resource scopes. Legacy Operator/Viewer tokens with no scope assignments preserve their previous global role behavior.

## Current boundary

This is the first resource-scope increment, not complete row-level RBAC. Certificate/domain metadata reads, renewal-policy edits, automatic renewal configuration, deployment history reads and notification settings are still governed by the existing role-level authorization. Private-key export and token/audit administration remain Bootstrap-Admin-only.
