# SSLGuard implementation status

Baseline: SSLGuard Software Development Technical Specification, V1.0.

| Phase | Scope | Status in 0.1.0 |
|---|---|---|
| 0 | Repository, build and project baseline | Partial: Go modules, UI, CI and build scripts are present |
| 1 | Domain registration and public certificate monitoring | Implemented foundation |
| 2 | ACME, DNS providers and certificate import | Not implemented |
| 3 | Windows/Linux Agent registration and mTLS heartbeat | Foundation implemented; task queue execution is not implemented |
| 4 | Nginx/IIS deployment, verification and rollback | Not implemented |
| 5 | Automated renewal and notifications | Not implemented |
| 6 | Full RBAC, security hardening and recovery tests | Partial; requires further review |
| 7 | Release packages and installation workflows | CI cross-build workflow included; installer packaging remains incomplete |

This status file must be updated at the end of each phase. Do not mark a phase complete until its acceptance tests in the technical specification pass.
