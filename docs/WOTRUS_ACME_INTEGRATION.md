# WoTrus ACME integration

## Scope

SSLGuard uses its built-in ACME client to request and renew certificates from a WoTrus ACME Directory. The target servers do not need the WoTrus `wtcertbot` binary: SSLGuard performs ACME account registration, challenge handling, issuance, encrypted storage, renewal, and Agent deployment through its existing control-center workflow.

This is an ACME integration, not a WoTrus order/billing API integration. Purchasing an order and initializing WoTrus automation remain in the WoTrus Buy portal.

## Requirements from the WoTrus guide

The supplied *WoTrus ACME Automation Tool User Guide* describes this sequence:

1. Register or sign in to a WoTrus Buy account.
2. Purchase an SSL certificate and open **Order Management → Automation**.
3. Initialize the automation configuration.
4. Obtain the order's EAB KID and HMAC key and choose the operating-system tool download shown by WoTrus.
5. Configure DNS API credentials when using DNS validation.

The guide identifies only **Superfast SSL (RSA)** and **Superfast SSL Wildcard (RSA)** as products that support its automation workflow.

The guide shows EAB KID/HMAC values and tool download links, but it does **not** state the ACME Directory URL. SSLGuard must not guess this URL or substitute the WoTrus home page, Buy portal URL, or a tool download URL. Obtain the exact ACME Directory URL for the account/order from the WoTrus automation page or WoTrus technical support. If WoTrus does not expose a compatible public ACME Directory, the standard ACME integration cannot be completed from this guide alone.

## Configure WoTrus in SSLGuard

1. In **Certificate Center → CA / DNS Providers**, use the **WoTrus ACME Integration** guide to prefill the provider name.
2. Enter the exact HTTPS ACME Directory URL supplied for the WoTrus automation account/order.
3. Select **Test ACME Directory**. SSLGuard checks the ACME directory document and reports whether `meta.externalAccountRequired` is set.
4. Save the provider only after the directory test succeeds.
5. Open **Certificates → Request / Manage Certificate**, select the saved WoTrus provider, and enter the requested domains and contact email.
6. Enter the order's EAB KID and HMAC key together. If the directory declares EAB required, both are mandatory. Supplying only one is rejected.
7. Select a supported challenge method and submit the issuance request.

A successful Directory test proves only that SSLGuard can read the ACME Directory and inspect its metadata. It does not prove that the WoTrus order is eligible, that the EAB pair is valid, or that the CA will issue the requested product.

## DNS validation and CNAME delegation

SSLGuard supports:

- **HTTP-01** when the public validation path can reach the control center on TCP port 80.
- **DNS-01** using Cloudflare, Alibaba Cloud DNS (AliDNS), Tencent Cloud DNSPod, AWS Route 53, or DigitalOcean.

For the WoTrus guide's DNS workflow, select **AliDNS** or **Tencent Cloud DNSPod** and provide a dedicated least-privilege credential.

DNS-01 supports both direct TXT publication and CNAME delegation. With the pinned Lego v5.3.1 client, CNAME following is enabled by default: when `_acme-challenge.<domain>` points to another name, the DNS provider publishes the TXT record at the effective CNAME target. The API credential must be able to manage the target DNS zone. The DNS permission test reports the actual TXT record owner name and attempts cleanup.

To use delegation, create the appropriate `_acme-challenge` CNAME record in DNS before issuance. Confirm that it resolves to the intended target and that the selected provider credential can create and remove TXT records in that target zone.

The WoTrus guide also lists an `--https` mode. SSLGuard currently exposes HTTP-01 and DNS-01 only; the guide's `--https` option is not represented as a supported SSLGuard challenge mode.

## EAB and renewal security

- EAB KID is stored as a non-secret account identifier so separate orders using different KIDs at the same Directory URL and email do not share an ACME account.
- EAB HMAC is used only during ACME account registration. It is not retained in the long-lived ACME account record or provider definition. If an Operator submission waits for Bootstrap Admin approval, the request payload is encrypted in the approval Vault temporarily and cleared after approval execution, rejection, or expiry.
- The ACME account private key and registration are encrypted in the local Vault.
- Account identity is scoped by ACME Directory URL, contact email, and EAB KID.
- The managed certificate retains the EAB KID internally so renewal reuses the correct ACME account. Renewal does not need the original HMAC key after successful account registration.
- DNS API credentials are encrypted in the Vault and reused for renewal.
- Certificate private keys remain encrypted, certificate versions are retained on replacement/renewal, and deployment continues through the existing Agent task workflow.

Existing ACME accounts created by earlier SSLGuard versions are migrated into the empty/legacy EAB scope so existing certificates can continue to renew with their saved account identity.

## Current boundaries

- WoTrus order purchase, order initialization, order status, billing, product selection, and certificate download through a vendor-specific order API are not implemented. Those actions remain in WoTrus Buy until WoTrus supplies an official API specification and account permissions.
- The supplied guide does not provide the ACME Directory URL. A real WoTrus issuance test cannot be completed until that URL and a valid order-specific EAB pair are available.
- CI verifies the generic ACME/EAB and DNS-01/CNAME behavior against local test services. This is not a claim of WoTrus production issuance.
- Production acceptance requires a WoTrus account/order, a domain controlled by the operator, the actual Directory URL, the issued EAB pair, and a controlled DNS zone.

