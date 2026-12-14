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

## What SSLGuard currently does

- ACME issuance and renewal use the selected lego directory shortcode.
- ZeroSSL EAB is generated through lego; for other CAs, SSLGuard checks the ACME directory metadata and uses the supplied KID/HMAC when required.
- HTTP-01 is supported. DNS-01 currently supports Cloudflare only.
- PEM/CRT/KEY and PFX/P12 commercial certificates can be imported, validated, stored encrypted, versioned, and deployed.
- Manually imported commercial certificates are not automatically renewed.

## Not implied by this matrix

- A successful production account registration or certificate issuance for every listed CA.
- A vendor-specific purchase, order, billing, or certificate lifecycle API integration.
- Custom ACME directory URLs configured by the user.
- Production validation of each CA's product profile, EAB credentials, chain policy, rate limits, and renewal behavior.

CI uses Pebble to test the generic ACME issuance/renewal path and an EAB-required ACME profile. Each vendor still requires an authorized account and separate production acceptance before being advertised as live-verified.

## References

- [lego CA server shortcodes](https://go-acme.github.io/lego/advanced/caservers/)
- [lego v5.3.1 release](https://github.com/go-acme/lego/releases/tag/v5.3.1)
