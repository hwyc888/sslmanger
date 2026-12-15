# Windows Agent installation (no PowerShell required)

The Windows release ZIP contains a native interactive installer named `SSLGuard-Agent-Setup.exe`. End users do not need to open PowerShell, run `sc.exe`, or manually create the Windows service.

## Requirements

- Windows 10 or Windows Server, 64-bit AMD64.
- A reachable SSLGuard control center over HTTPS.
- A one-time Agent enrollment token created by a Bootstrap Admin in **Resource Management → Server Nodes**. The token expires after 15 minutes.
- If the control center uses SSLGuard's built-in self-signed TLS certificate, obtain `agent-ca.crt` from the control-center administrator through a trusted channel. Verify its SHA-256 fingerprint with the administrator. Never copy `agent-ca.key`.

## First installation

1. Download and extract the complete `sslguard-VERSION-windows-amd64.zip` release package. Do not run the standalone `sslguard-agent.exe`; it is the background service worker, not the installer.
2. Double-click `SSLGuard-Agent-Setup.exe`. Windows displays a UAC prompt because installing a system service requires administrator permission. Approve it.
3. Enter the control-center HTTPS URL, one-time enrollment token, and a display name for this Windows computer. The token is not echoed while typing.
4. If the control center uses a public, system-trusted TLS certificate, leave the server CA path empty. If it uses the built-in self-signed certificate, place the verified `agent-ca.crt` beside the setup executable or enter its full path when prompted.
5. The installer enrolls the Agent over HTTPS, creates its mTLS identity, installs the Agent and updater helper, protects the identity directory ACL, registers the `SSLGuardAgent` service as LocalSystem, configures automatic startup and rollback recovery, and starts the service.

The installer uses the following locations:

- Program files: `%ProgramFiles%\SSLGuard\`
- Agent identity/configuration: `%ProgramData%\SSLGuard\Agent\`
- Windows service: `SSLGuardAgent`

The Agent private key and configuration are readable only by LocalSystem and local Administrators. The one-time enrollment token is not saved.

## Verify the installation

Open Windows Services (`services.msc`) and confirm **SSLGuard Agent** is Running with Startup Type **Automatic**. In the SSLGuard console, open **Resource Management → Server Nodes** and wait for the first authenticated heartbeat.

A Running Windows service confirms that the process started; it does not prove that the control center is reachable. If the node does not appear online within one minute, check the control-center URL, firewall reachability, system clock, and server CA trust.

## Upgrade or repair

Extract the complete newer Windows release ZIP and double-click its `SSLGuard-Agent-Setup.exe`. If an existing Agent service and configuration are found, the installer updates the executable and updater helper while preserving the existing mTLS identity and service data. It does not ask for a new enrollment token. If the service was already stopped, its stopped state is preserved.

If an earlier installation was interrupted after enrollment but before service creation, rerun the setup executable. It detects the existing `agent.json` and resumes installation without consuming another enrollment token.

## Uninstall

The Windows release ZIP includes `SSLGuard-Agent-Uninstall.exe`. Double-click it and approve the Windows UAC prompt. The native uninstaller stops and removes the `SSLGuardAgent` service and Program Files binaries while preserving the Agent identity and configuration under `%ProgramData%\\SSLGuard\\Agent`. This allows a later reinstall to reuse the existing enrollment without consuming another one-time token.

To permanently remove the mTLS identity and configuration, use an elevated Command Prompt and run:

```cmd
SSLGuard-Agent-Uninstall.exe --purge-data
```

The uninstaller deliberately leaves certificates in `LocalMachine\\My` untouched because they may be shared with other services.

## Windows 10 note

Windows 10 x64 can run the Agent as a background Windows service and report its heartbeat to the control center. The current IIS certificate deployment integration is separately qualified for Windows Server 2019 or newer; installing the Agent on Windows 10 does not make that workstation an accepted IIS deployment target.
