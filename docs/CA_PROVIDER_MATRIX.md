# SSLGuard CA provider matrix

This matrix describes the ACME directory shortcodes available through the repository's pinned `github.com/go-acme/lego/v5 v5.3.1` dependency. A listed shortcode means the library knows the ACME directory URL; it does **not** mean SSLGuard has completed a live production account, product eligibility, EAB, issuance, and renewal acceptance with that vendor.

| Provider | Code | Product / environment | EAB handling |
|---|---|---|---|
| Let's Encrypt | `letsencrypt` | DV production | Not required |
| Let's Encrypt | `letsencrypt-staging` | Test directory | Not required |
| ZeroSSL | `zerossl` | DV ACME | SSLGuard obtains EAB through lego's ZeroSSL integration |
| Google Trust Services | `googletrust` | DV production | Supplied if the directory metadata requires it |
| Google Trust Services | `googletrust-staging` | Test directory | Supplied if the directory metadata requires it |
| Actalis | `actalis` | ACME | Supplied if the directory metadata requires it |
| GlobalSign | `globalsign` | ACME | Supplied if the directory metadata requires it |
| DigiCert | `digicert` | ACME Automation | Supplied if the directory metadata requires it |
| Sectigo | `sectigo` | DV | Supplied if the directory metadata requires it |
| Sectigo | `sectigoov` | OV | Supplied if the directory metadata requires it |
| Sectigo | `sectigoev` | EV | Supplied if the directory metadata requires it |
| SSL.com | `sslcomrsa` | DV RSA | Supplied if the directory metadata requires it |
| SSL.com | `sslcomecc` | DV ECC | Supplied if the directory metadata requires it |
| FreeSSL | `freessl` | DV ACME | Supplied if the directory metadata requires it |
| LiteSSL | `litessl` | ACME | Supplied if the directory metadata requires it |
| PeeringHub | `peeringhub` | ACME | Supplied if the directory metadata requires it |


## Add a CA that is not in the built-in list

A Bootstrap Administrator can add a reusable custom provider in **Service Providers → Add Custom Provider**:

1. Enter a display name.
2. Paste the complete HTTPS ACME Directory URL supplied by the CA (for example, `https://acme.example.com/directory`).
3. Select **Test ACME Directory**. SSLGuard reads the ACME directory document and reports whether `meta.externalAccountRequired` is set.
4. Save the provider. It is stored in the local SQLite database and becomes selectable in the certificate issuance form.
5. If the CA requires EAB, enter its KID and HMAC key in the issuance form. EAB credentials are not stored in the provider definition.
6. The issued certificate retains the selected Directory URL so later ACME renewal uses the same CA directory, even if the provider entry is later edited or removed.

Custom directory requests require HTTPS and publicly routable destinations. SSLGuard blocks localhost, private, link-local, and reserved IP ranges to prevent server-side request forgery. Private/internal ACME endpoints are not supported by this default configuration. The directory's advertised ACME resource URLs must also use HTTPS.

A successful directory test confirms protocol discovery only; it does not prove account eligibility, successful EAB registration, certificate issuance, product entitlement, or production renewal. Those still require a CA account and separate acceptance.

## WoTrus ACME onboarding

WoTrus is configured as a custom ACME provider because the supplied WoTrus guide does not include a Directory URL. Use the dedicated [WoTrus ACME integration runbook](WOTRUS_ACME_INTEGRATION.md). The guide identifies only Superfast SSL (RSA) and Superfast SSL Wildcard (RSA) as automation-eligible products and shows order initialization plus EAB KID/HMAC values. Do not guess the Directory URL; obtain the exact URL from the WoTrus automation page or support. WoTrus order purchase and vendor-specific order APIs are not integrated.

## What SSLGuard currently does

- ACME issuance and renewal use the selected built-in lego directory shortcode or saved custom HTTPS Directory URL.
- ZeroSSL EAB is generated through lego; for other CAs, SSLGuard checks the ACME directory metadata and uses the supplied KID/HMAC when required.
- HTTP-01 is supported. DNS-01 supports Cloudflare, Alibaba Cloud DNS (AliDNS), Tencent Cloud DNSPod, AWS Route 53, and DigitalOcean. DNS-01 follows CNAME delegation by default with the pinned Lego v5.3.1 client; TXT records are published at the effective CNAME target. The DNS permission test reports the actual TXT owner name. DNS API credentials are encrypted in the local Vault and reused for renewal; legacy Cloudflare token records remain compatible.
- EAB-scoped ACME accounts are isolated by Directory URL, contact email, and EAB KID. The HMAC key is used for initial account registration and is not retained in the long-lived ACME account record (pending Operator approvals keep the request payload encrypted temporarily); the ACME account key/registration are encrypted in the Vault.
- PEM/CRT/KEY and PFX/P12 commercial certificates can be imported, validated, stored encrypted, versioned, and deployed.
- Manually imported commercial certificates are not automatically renewed.



## Test DNS credentials and record permissions

Before issuing a certificate, a Bootstrap Administrator can test a DNS provider from the ACME issuance form:

1. Select the DNS provider and enter its API credentials.
2. Enter a fully qualified domain name in a DNS zone the account is authorized to manage (no wildcard).
3. Click **Test DNS credentials and TXT permissions**.
4. SSLGuard asks the provider to create a temporary random TXT record at `_acme-challenge.<domain>`, then immediately calls the provider cleanup operation.
5. A successful result confirms that the configured credentials can create and remove the ACME challenge record for that zone.

The test performs real DNS writes. Use only a zone you control and expect a temporary TXT record. If cleanup fails, the API reports that manual cleanup may be required and provides the record owner name. Test credentials are not persisted; they are sent only for the permission-test request. The normal certificate issuance flow continues to encrypt DNS credentials in the Vault for renewal.

The permission-test endpoint is restricted to the Bootstrap Administrator and records an audit event containing the provider and domain, never the credentials. Unit tests verify create/cleanup sequencing, cleanup after partial failures, access control, and response redaction. The test does not prove that every vendor account has completed production ACME issuance; it tests the DNS API permissions for the selected zone.

## DNS-01 provider support

The certificate issuance form offers these DNS API providers:

| Provider ID | DNS service | Required credentials | Optional credentials/settings |
|---|---|---|---|
| `cloudflare` | Cloudflare DNS | API Token | — |
| `alidns` | Alibaba Cloud DNS | AccessKey ID, AccessKey Secret | STS Security Token, Region ID |
| `tencentcloud` | Tencent Cloud DNSPod | SecretId, SecretKey | Session Token, Region |
| `route53` | AWS Route 53 | Access Key ID, Secret Access Key, Region | Session Token, Hosted Zone ID, Assume Role ARN |
| `digitalocean` | DigitalOcean DNS | API Token | — |

Use a dedicated credential with only the DNS zone/record permissions needed to create, check, and remove ACME TXT records. Do not use a cloud account's root or owner credential.

DNS credentials are serialized and encrypted by the local Vault under the managed certificate's secret purpose. They are not returned by certificate APIs. Renewal decrypts the same credential set and uses the recorded DNS provider. Existing Cloudflare certificates that stored a single encrypted API token remain supported.

Provider construction is covered by unit tests. Cloudflare, DigitalOcean, Route 53, and Tencent Cloud DNSPod adapter API-contract tests verify authentication/signing, TXT creation/deletion, and permission failures against local API stubs. CI Pebble integrations exercise generic HTTP-01 and wildcard DNS-01 issuance/renewal with a local challenge DNS server and verify encrypted credential persistence/reuse; these tests do not call any cloud vendor's live API. AliDNS currently has constructor coverage only because the upstream Lego adapter does not expose a per-instance endpoint or HTTP-client injection seam for a hermetic API test. Every provider still needs a controlled account/zone acceptance test before being described as production-verified. An opt-in **Cloudflare live DNS-01 acceptance** workflow is also available through manual `workflow_dispatch`: it uses a dedicated GitHub Actions environment, the real Cloudflare API and public DNS, and the Let's Encrypt Staging directory to verify the permission probe, wildcard issuance, renewal with the encrypted stored token, certificate version history, and TXT cleanup. It is not run by normal CI and does not count as production CA or target-host deployment acceptance until an operator runs it successfully.

## Not implied by this matrix

- A successful production account registration or certificate issuance for every listed CA.
- A vendor-specific purchase, order, billing, or certificate lifecycle API integration.
- Production validation of each CA's product profile, EAB credentials, chain policy, rate limits, and renewal behavior.

CI uses Pebble to test the generic ACME issuance/renewal path and an EAB-required ACME profile. Each vendor still requires an authorized account and separate production acceptance before being advertised as live-verified.

## References

- [lego CA server shortcodes](https://go-acme.github.io/lego/advanced/caservers/)
- [lego v5.3.1 release](https://github.com/go-acme/lego/releases/tag/v5.3.1)
