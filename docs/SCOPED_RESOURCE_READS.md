# Resource-scoped Operator read authorization

This increment extends scoped Operator tokens with direct domain-ID assignments, alongside the existing Agent and managed-certificate scopes.

## Read filtering

- Certificate scopes filter managed-certificate lists, details, version history, renewal policies, and notification events.
- Domain scopes filter monitoring-domain inventory and discovered public-certificate records by assigned domain IDs.
- When both domain and certificate scopes are configured, domain inventory and discovered-certificate reads require both the domain ID and the domain hostname/SNI to match the assigned managed-certificate DNS names. With only one of these scopes configured, that dimension alone filters domain visibility.
- Job detail reads use the same filtered domain inventory.
- Agent scopes filter Agent inventory, deployment history, Agent task history, and Agent targets inside renewal-policy responses.
- When both Agent and certificate scopes are configured, deployment history and creation/retry operations must match both.

Wildcard certificate names continue to match concrete subdomains. DomainIDs does not alter managed-certificate, Agent, or deployment permissions; those dimensions remain governed by their own scopes, and an omitted scope list retains existing role-level access. Private-key export remains Bootstrap-Admin-only.

## Write authorization

- Manual certificate renewal and renewal-policy updates require certificate scope.
- Every Agent selected as a renewal deployment target must also be in Agent scope.
- Domain probing requires an explicit matching domainIds assignment. A certificate-only scope does not authorize domain probing.
- Scoped Operators cannot create new domains or perform unrestricted ACME issuance/certificate import.
- Agent connectivity-check task creation (`agent.ping`) requires Agent scope.
- Existing deployment creation and retry checks continue to require the matching Agent and certificate scopes.

A scoped Operator may still access resources in any dimension for which no scope list was configured, preserving the semantics of the original resource-scope increment. Legacy tokens without scope assignments retain existing role-based behavior.

## Validation

Server tests cover domain-scope persistence and migration, API validation of assigned domain IDs, filtered domain/discovered-certificate/job reads, probe denial outside the assigned domain, and backward compatibility for legacy unscoped tokens. Existing certificate/Agent/deployment/renewal-policy scope tests remain in place. All authorization checks are enforced in API handlers; hiding UI controls is not an authorization boundary.
