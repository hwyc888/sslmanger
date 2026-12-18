# Commercial CA integration plan

## Current capability

SSLGuard can import and manage certificates purchased from a commercial CA when the operator has the certificate and its matching private key:

- PEM/CRT/KEY or Fullchain + private key.
- PFX/P12 with its export password.
- Optional intermediate/issuer chain.
- Certificate domain, validity and private-key matching checks.
- Encrypted private-key storage in the local Vault.
- Stable managed-certificate identity, version history and Nginx deployment.

Imported certificates are marked as manually managed (`ca: "manual"`). Their issuer name and serial number are retained as certificate metadata. SSLGuard does not currently purchase, renew or download these certificates through a commercial CA API.

## ACME-compatible commercial CA products

For a commercial CA product that exposes a compatible ACME Directory, SSLGuard can use the existing ACME issuance and renewal path instead of requiring a separate vendor order adapter:

- Add the CA's exact HTTPS ACME Directory URL as a custom provider and test the directory metadata.
- Supply the provider-issued EAB KID and HMAC key when account registration requires EAB.
- Select HTTP-01 or DNS-01. DNS-01 supports the built-in DNS API providers and CNAME delegation through the pinned Lego client.
- SSLGuard stores the ACME account key, certificate private key, and DNS credentials encrypted in the Vault and reuses the saved account/credentials for renewal.

ACME account records are isolated by Directory URL, contact email, and EAB KID. The EAB HMAC key is not retained in the long-lived ACME account record. If an Operator request waits for Bootstrap Admin approval, its payload is encrypted in the approval Vault temporarily and cleared after approval execution, rejection, or expiry. The account's EAB KID is retained internally with the managed certificate so renewal selects the correct account.

### WoTrus first integration

The supplied WoTrus guide describes order automation initialization, EAB credentials, and DNS TXT/CNAME or HTTP validation options. It identifies only Superfast SSL (RSA) and Superfast SSL Wildcard (RSA) as products supporting its automation flow. The guide does not include an ACME Directory URL, so SSLGuard requires the exact URL from the WoTrus account/order page or technical support before a real connection test. See [WoTrus ACME integration](WOTRUS_ACME_INTEGRATION.md).

SSLGuard currently does not call WoTrus purchase, billing, order initialization, order status, or vendor-specific certificate-download APIs. Those remain manual in WoTrus Buy until WoTrus supplies an official API specification and account permissions. Generic ACME/EAB CI coverage is not a substitute for a live WoTrus order and production issuance test.

## Why a provider adapter is required

Commercial CA APIs are not interchangeable. Account products, API credentials, order identifiers, domain-control validation, renewal windows, certificate downloads and revocation policies vary by provider and subscription. An API integration must be built against the exact CA product and account permissions instead of assuming that a vendor name implies API access.

ACME-compatible commercial products should use the existing ACME client path when the CA exposes a compatible directory and account policy. Non-ACME products require a provider-specific adapter.

## Adapter boundary

A future provider integration should implement these operations:

1. Validate the configured account credentials and product permissions.
2. Create or renew an order for the exact managed domain set.
3. Report order and domain-validation status.
4. Download the issued leaf certificate and intermediate chain.
5. Return the bundle to the common certificate-import/validation path.
6. Record provider order IDs and renewal events without storing private credentials in task payloads.
7. Support revocation only when the operator explicitly requests it and the provider supports it.

The common certificate pipeline remains responsible for validating SAN coverage, validity dates, certificate/private-key matching, issuer-chain parsing, encrypted storage, version history and deployment.

## Security requirements

- Provider credentials must be encrypted with the local Vault and must never be returned by management APIs.
- Do not place API secrets, private keys or PFX passwords in SQLite task payloads, audit messages or application logs.
- Use least-privilege API scopes and TLS-protected provider endpoints.
- Apply request timeouts, bounded retries and provider rate-limit handling.
- Preserve the current active certificate until the replacement bundle passes validation.
- Keep the previous version available for audit and recovery.

## Integration decision required

Before implementing a real commercial CA connector, select the exact provider and product/account plan (for example, a named CA's DV/OV/EV or managed-certificate product) and provide its API documentation and credential model. Until then, the provider-neutral import and management workflow is the supported path.
