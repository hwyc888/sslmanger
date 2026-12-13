# Scoped operator access tokens

Bootstrap administrators can issue Operator or Viewer tokens with optional resource scopes. Scope assignments are stored in SQLite separately from the token hash.

## Resource scopes

- **agentIds**: registered Agents this token may operate or deploy to.
- **certificateIds**: managed certificates this token may read and operate.
- **domainIds**: registered monitoring domains this token may read and probe.

The three dimensions are independent. An omitted or empty list leaves that dimension unrestricted, preserving the existing role behavior. When both Agent and certificate scopes are set, deployment operations must match both. For domain inventory and discovered-certificate reads, configured domain and certificate scopes are intersected: the domain ID must be assigned and its hostname or SNI must match an assigned certificate DNS name. A domain-only scope filters by domain ID.

DomainIDs only filters domain-bound resources; it does not change managed-certificate, Agent, or deployment permissions. Those dimensions continue to follow their own scope lists; if a list is omitted, existing role-level access for that dimension remains. Private-key export remains Bootstrap-Admin-only. A scoped token can probe only explicitly assigned domain IDs (and must also satisfy certificate scope when that scope is configured). It cannot create new domains.

A token can contain at most 100 resource IDs across all three lists. The API validates that every referenced Agent, managed certificate, and domain exists.

## API

Bootstrap Admin creates a token with optional scope arrays:

~~~http
POST /api/v1/access-tokens
Authorization: Bearer <bootstrap-admin-token>
Content-Type: application/json

{
  "name": "Production Domain Operator",
  "role": "operator",
  "expiresInDays": 90,
  "agentIds": ["linux-agent-id"],
  "certificateIds": ["managed-certificate-id"],
  "domainIds": ["monitoring-domain-id"]
}
~~~

The raw token is returned only once. The list endpoint returns scope metadata but never the token or token hash.

## Enforced operations

The server checks scopes for:

- Agent connectivity-check task creation (`agent.ping`) requires Agent scope; manual Nginx/IIS deployment creation and failed-deployment retry require both Agent and certificate scopes.
- Managed-certificate reads and renewal operations (certificate dimension).
- Agent inventory and deployment/task history (Agent and certificate dimensions).
- Domain inventory, discovered public certificate inventory, and job detail (domain scope, plus certificate scope when configured).
- Domain probe creation (explicit domain scope).

A scoped token cannot create a new domain. A domain probe outside the assigned domain IDs returns HTTP 403 and records an access.denied audit event. Bootstrap Admin bypasses resource scopes; legacy tokens without scope assignments retain their existing global role behavior.

Private-key export and token/audit administration remain Bootstrap-Admin-only.
