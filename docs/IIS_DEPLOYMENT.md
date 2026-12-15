# SSLGuard Windows IIS deployment

This is the first Windows deployment integration. It updates an existing HTTPS binding on one named IIS site. It does not create sites, add new bindings, edit application pools, or run arbitrary PowerShell commands.

## Requirements

- Windows Server 2019 or newer with IIS installed.
- IIS Management Tools available, including `%windir%\System32\inetsrv\Microsoft.Web.Administration.dll`.
- A registered Windows Agent enrolled with mTLS.
- The Windows Agent service must run as **LocalSystem** (the default created by `install-agent-windows.ps1`). The deployment requires access to the LocalMachine certificate store and IIS configuration.
- The IIS site must already have exactly one HTTPS binding matching the selected host name and port.

## Prepare the IIS binding

In IIS Manager:

1. Select the target site and open **Bindings**.
2. Add or verify an **https** binding for the certificate hostname and HTTPS port (normally 443).
3. Enable **Require Server Name Indication (SNI)** for host-header bindings.
4. Confirm that no second binding on the same site uses the same hostname and port with a different IP address. SSLGuard rejects ambiguous matches.

The site name is the exact IIS site name (for example, `Default Web Site`). The hostname must be covered by the selected certificate. Wildcard certificates require a concrete host name such as `app.example.com`.

## Install and enroll the Windows Agent

Extract the complete Windows AMD64 release ZIP and double-click `SSLGuard-Agent-Setup.exe`. Approve the Windows UAC prompt, then enter the control-center HTTPS URL, one-time enrollment token, Agent name, and (when required) the verified control-center `agent-ca.crt` path. The setup executable enrolls the Agent and installs the `SSLGuardAgent` Windows service without requiring PowerShell. See [Windows Agent installation](WINDOWS_AGENT_INSTALLATION.md) for details.

The service runs as **LocalSystem** and starts automatically. Do not change it to an unprivileged identity unless the certificate private-key ACL and IIS configuration permissions have been deliberately provisioned and tested.

### Upgrade and uninstall

For upgrades, extract the newer complete Windows release ZIP and double-click its `SSLGuard-Agent-Setup.exe` again. The installer preserves the existing Agent config and mTLS identity and does not require another enrollment token. If the service was already stopped, that state is preserved.


If the service was running, the installer stops it, replaces the binary, updates the service path, and starts it again. If it was stopped, that state is preserved.

To remove the Windows service and Program Files binaries:

```powershell
.\uninstall-agent-windows.ps1
```

Uninstall preserves `C:\ProgramData\SSLGuard\Agent` and certificates in LocalMachine\My. To also remove the Agent identity and config, explicitly run `-PurgeData`:

```powershell
.\uninstall-agent-windows.ps1 -PurgeData
```

The LocalMachine certificate store is never purged automatically because certificates may be shared with other Windows services or bindings.

## Create an IIS deployment

In the SSLGuard console (Bootstrap Admin):

1. Select a registered Windows Agent.
2. Select an active managed certificate.
3. Enter the exact IIS site name.
4. Enter a concrete hostname covered by the certificate.
5. Enter the existing HTTPS binding port.
6. Choose the address and port used for the post-deployment TLS check (defaults to `127.0.0.1` and the HTTPS binding port).

The control center queues only certificate ID, site name, hostname and ports. The private key is not stored in the task payload. The Windows Agent fetches certificate material separately over mTLS and only while holding the active task lease.

## Deployment and rollback

The Windows Agent performs a fixed local operation:

1. Validate the certificate/private-key pair, hostname, validity dates and expected SHA-256 fingerprint.
2. Convert the certificate chain and private key to a PFX in memory, protected by a random one-time password.
3. Import the PFX into the LocalMachine\My certificate store.
4. Locate exactly one existing HTTPS binding matching the selected IIS site, hostname and port.
5. Save the previous certificate hash, certificate store and SSL flags.
6. Apply the new certificate to that binding and enable SNI while preserving other SSL flags.
7. Connect to the configured verification address using the selected hostname for SNI and compare the served leaf certificate fingerprint.

If TLS verification fails, the Agent restores the previous certificate hash/store and SSL flags. If there was no previous certificate associated with the binding, it removes the new SSL association. A certificate imported into LocalMachine\My is intentionally not deleted during rollback because it may be shared by another Windows service or binding; review unused certificates under local certificate-retention policy.

The Agent invokes one embedded, fixed PowerShell script with structured JSON on standard input. Task data is never interpolated into a shell command, and no arbitrary PowerShell or command execution is exposed.

## Current limitations

- The matching HTTPS binding must already exist; SSLGuard does not create or change the site, IP address, host header or port.
- The operation updates one binding at a time. Multiple matching IP-specific bindings are rejected as ambiguous.
- The certificate is imported into LocalMachine\My. Centralized Certificate Store (CCS) bindings are rejected; use the LocalMachine certificate store. Existing certificates are retained; automatic certificate-store garbage collection is not performed.
- The TLS verification endpoint must be reachable from the Windows Agent and present a publicly/system-trusted certificate chain.
- CI runs a real IIS integration test on a Windows Server runner. It creates an isolated IIS site and SNI HTTPS binding, imports a trusted CA and initial certificate into LocalMachine stores, deploys a new PFX through the production PowerShell path, verifies the served TLS fingerprint and SNI binding, rejects an untrusted replacement, and verifies that the previous certificate binding is restored. Validate the same workflow on the target production Windows Server version and IIS configuration before rollout.
