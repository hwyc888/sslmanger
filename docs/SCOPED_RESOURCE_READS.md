# Resource-scoped Operator read authorization

This increment extends scoped Operator tokens from deployment authorization to resource-aware reads and renewal operations.

## Read filtering

For tokens with certificate scopes, the API filters:

- Managed certificate list, details and version history.
- Domains whose hostname or SNI matches an assigned managed certificate DNS name.
- Discovered public certificate records associated with those domains.
- Renewal policies for assigned certificates.
- Notification events for assigned certificates.
- Job details associated with assigned certificate domains.

For tokens with Agent scopes, the API filters:

- Agent inventory.
- Nginx/IIS deployment history and Agent task history.
- Agent targets inside renewal policy responses.

When both scope dimensions are configured, deployment history must match both. Renewal policies are retained only when their certificate is in scope, and only deployment targets whose Agent is in scope are returned.

Wildcard certificate names are matched to concrete subdomains. Domain visibility is derived from assigned managed certificate names because this version does not yet define a separate domain-ID scope.

## Write authorization

- Manual certificate renewal requires the certificate scope.
- Renewal-policy updates require the certificate scope.
- Every Agent selected as a renewal deployment target must also be in Agent scope.
- Scoped Operators cannot create/probe unassigned global domains.
- Scoped Operators cannot run unrestricted ACME issuance or import a new certificate into the shared inventory.
- Existing deployment creation and retry checks continue to require the matching Agent and certificate scopes.

A scoped Operator may still access resources in any dimension for which no scope list was configured, preserving the semantics of the first resource-scope increment. Legacy tokens without scope assignments retain existing role-based behavior.

## Validation

Server tests exercise filtered certificate/Agent/task/deployment/renewal-policy lists, certificate detail and version denial, out-of-scope renewal changes, and denial of global resource operations. All authorization checks are enforced in the API handlers; hiding UI controls is not considered an authorization boundary.
