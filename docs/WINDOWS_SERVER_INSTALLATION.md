# Windows server installation

SSLGuard Server supports native Windows Service Control Manager hosting. The service is named `SSLGuardServer` and runs as `LocalSystem`; its data directory ACL is restricted to SYSTEM and local Administrators. The service runner reports start/stop state to Windows SCM and performs graceful HTTP shutdown on service stop.

## First installation

Open an elevated PowerShell session in the Windows release package directory:

~~~powershell
.\\install-server-windows.ps1 -BinaryPath .\\sslguard-server.exe
~~~

The service starts automatically with a loopback-only listener (`127.0.0.1:8443`) and a generated local server certificate. Configure a production hostname and TLS certificate before exposing the control center externally:

~~~powershell
.\\install-server-windows.ps1 -BinaryPath .\\sslguard-server.exe `
  -Listen 0.0.0.0:8443 `
  -ServerNames sslguard.example.com `
  -DataDir C:\\ProgramData\\SSLGuard\\Server `
  -TlsCert C:\\ProgramData\\SSLGuard\\Server\\certs\\fullchain.pem `
  -TlsKey C:\\ProgramData\\SSLGuard\\Server\\certs\\privkey.pem `
  -Http01Port 80
~~~

Both TLS paths must be supplied together. Keep the private key accessible to LocalSystem but not to ordinary users. The installer restricts the server data directory to SYSTEM and Administrators; store custom TLS files under that directory when possible.

The first start creates `admin.token`, `enrollment.token`, `agent-ca.crt`, `agent-ca.key`, `vault.key`, and `sslguard.db` under the configured data directory. Protect and back up this directory; it contains the control-plane identity and encrypted certificate secrets. Read `admin.token` securely and never place it in source control or command history.

Check service status and logs:

~~~powershell
Get-Service SSLGuardServer
Get-WinEvent -LogName Application -MaxEvents 100 | Where-Object { $_.ProviderName -eq 'SSLGuardServer' }
~~~

Application logs are emitted through the Go standard logger. Configure Windows Event Log collection or your organization's service-log collector if persistent central logs are required.

## Upgrade

Run the installer again with the new binary:

~~~powershell
.\\install-server-windows.ps1 -BinaryPath .\\sslguard-server.exe
~~~

When no configuration parameters are supplied, the installer preserves the existing service command line and data directory. If the service was running, it is stopped for the binary replacement and restarted; if it was stopped, it remains stopped. Supplying any configuration parameter rebuilds the command line from the documented defaults plus the supplied values.

## Uninstall

Remove the service and binaries while preserving data:

~~~powershell
.\\uninstall-server-windows.ps1
~~~

To permanently delete the data directory as well:

~~~powershell
.\\uninstall-server-windows.ps1 -PurgeData
~~~

If the service was installed with a custom `-DataDir`, pass the same path to the uninstaller when using `-PurgeData`:

~~~powershell
.\\uninstall-server-windows.ps1 -PurgeData -DataDir C:\\ProgramData\\SSLGuard\\Server
~~~

Purging deletes the Vault key, Agent CA private key, database, administrator token, and certificate secrets. It cannot be undone.

## Operational notes

- The default listener is loopback-only. Configure firewall rules and a trusted TLS certificate before remote access.
- HTTP-01 requires inbound TCP port 80 on the public validation path. If another service owns that port, use a dedicated listener and proxy/forward the ACME challenge path.
- The service restarts automatically after an unexpected process failure. Windows Service Control Manager controls start, stop, and automatic startup.
- The server is not installed as a Windows service by the Agent installer; use this separate server installer.
