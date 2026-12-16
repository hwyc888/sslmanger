# Windows server installation

SSLGuard Server supports native Windows Service Control Manager hosting. The service is named `SSLGuardServer` and runs as `LocalSystem`; its data directory ACL is restricted to SYSTEM and local Administrators. The service runner reports start/stop state to Windows SCM and performs graceful HTTP shutdown on service stop.

## First installation

Open an elevated PowerShell session in the Windows release package directory:

~~~powershell
.\install-server-windows.ps1 -BinaryPath .\sslguard-server.exe
~~~

The service starts automatically with an all-interface IPv4 listener (`0.0.0.0:8443`) and a generated local server certificate. The generated certificate includes the machine hostname and active non-loopback IPv4 addresses. The public CA certificate used by Agents is `C:\ProgramData\SSLGuard\Server\agent-ca.crt`; copy only this certificate (never `agent-ca.key`) to each Agent through a trusted channel. If the machine's active IP addresses change, the generated server certificate is refreshed on restart under the same Agent CA, so enrolled Agents retain CA trust. Restrict TCP/8443 with Windows Firewall and network firewalls to the management and Agent networks; do not expose it directly to untrusted networks. For public deployments, configure a trusted TLS certificate and DNS name before exposing the control center:

~~~powershell
.\install-server-windows.ps1 -BinaryPath .\sslguard-server.exe `
  -Listen 0.0.0.0:8443 `
  -ServerNames sslguard.example.com `
  -DataDir C:\ProgramData\SSLGuard\Server `
  -TlsCert C:\ProgramData\SSLGuard\Server\certs\fullchain.pem `
  -TlsKey C:\ProgramData\SSLGuard\Server\certs\privkey.pem `
  -Http01Port 80
~~~

Both TLS paths must be supplied together. Keep the private key accessible to LocalSystem but not to ordinary users. The installer restricts the server data directory to SYSTEM and Administrators; store custom TLS files under that directory when possible.

The installer runs the server's read-only `--check-config` preflight with the effective service arguments before stopping or replacing an existing service. You can run it manually before installation or after changing settings:

~~~powershell
.\sslguard-server.exe --check-config `
  --listen=0.0.0.0:8443 `
  --data-dir="C:\ProgramData\SSLGuard\Server" `
  --server-names=sslguard.example.com `
  --http-01-port=80 `
  --tls-cert="C:\ProgramData\SSLGuard\Server\certs\fullchain.pem" `
  --tls-key="C:\ProgramData\SSLGuard\Server\certs\privkey.pem"
~~~

The check validates listener host/port and HTTP-01 port syntax, generated-certificate server-name syntax, and data-directory type, TLS certificate/key matching, certificate validity dates, Subject Alternative Names, and server-auth EKU when specified. It does not create or modify service data. It warns if a non-loopback listener uses the generated certificate or private-network probing is enabled. The generated certificate is signed by the private SSLGuard Agent CA: Agents using it must be given a trusted copy of `agent-ca.crt` and connect through a hostname or IP listed in the certificate. It does not verify external DNS/firewall reachability or certificate-chain trust from remote clients.

The first start creates `admin.token`, `enrollment.token`, `agent-ca.crt`, `agent-ca.key`, `vault.key`, `task-signing.key`, and `sslguard.db` under the configured data directory. `task-signing.key` is the independent Ed25519 private key used to sign Agent task envelopes; protect it with the server data-directory ACL and include it in encrypted backups. Protect and back up this directory; it contains the control-plane identity and encrypted certificate secrets. Read `admin.token` securely and never place it in source control or command history.

Check service status:

~~~powershell
Get-Service SSLGuardServer
sc.exe query SSLGuardServer
~~~

The server writes diagnostics to standard error. Windows Service Control Manager manages service state and restart policy but does not persist this output as Event Log entries; configure your organization's process-output collector if persistent application logs are required.

## Upgrade

Run the installer again with the new binary:

~~~powershell
.\install-server-windows.ps1 -BinaryPath .\sslguard-server.exe
~~~

When no configuration parameters are supplied, the installer preserves the existing service command line and data directory, while migrating only the exact previous defaults (`127.0.0.1:8443` and `localhost,127.0.0.1`) to the all-interface listener and automatic SAN detection. Custom settings are preserved. If the service was running, it is stopped for the binary replacement and restarted; if it was stopped, it remains stopped. Supplying any configuration parameter rebuilds the command line from the documented defaults plus the supplied values; re-supply any custom TLS certificate/key options when changing other settings.

## Uninstall

Remove the service and binaries while preserving data:

~~~powershell
.\uninstall-server-windows.ps1
~~~

To permanently delete the data directory as well:

~~~powershell
.\uninstall-server-windows.ps1 -PurgeData
~~~

If the service was installed with a custom `-DataDir`, pass the same path to the uninstaller when using `-PurgeData`:

~~~powershell
.\uninstall-server-windows.ps1 -PurgeData -DataDir C:\ProgramData\SSLGuard\Server
~~~

Purging deletes the Vault key, Agent CA private key, database, administrator token, and certificate secrets. It cannot be undone.

## Operational notes

- The default listener is `0.0.0.0:8443` (all IPv4 interfaces). Restrict it with Windows Firewall and network firewalls; use a trusted TLS certificate for browser and public-network access.
- HTTP-01 requires inbound TCP port 80 on the public validation path. If another service owns that port, use a dedicated listener and proxy/forward the ACME challenge path.
- The service restarts automatically after an unexpected process failure. Windows Service Control Manager controls start, stop, and automatic startup.
- The server is not installed as a Windows service by the Agent installer; use this separate server installer.
