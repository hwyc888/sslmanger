# Windows server installation

SSLGuard Server supports native Windows Service Control Manager hosting. The service is named `SSLGuardServer` and runs as `LocalSystem`; its data directory ACL is restricted to SYSTEM and local Administrators. The service runner reports start/stop state to Windows SCM and performs graceful HTTP shutdown on service stop.

## First installation

Open an elevated PowerShell session in the Windows release package directory:

~~~powershell
.\install-server-windows.ps1 -BinaryPath .\sslguard-server.exe
~~~

The service starts automatically with an all-interface listener (`0.0.0.0:8443`). When the built-in certificate is used, SSLGuard includes localhost, the machine hostname, and active non-loopback interface IP addresses in its SANs. Restrict inbound TCP 8443 to trusted management networks in Windows Defender Firewall; do not expose the management console directly to the public Internet. For a production hostname and trusted TLS certificate, configure:

~~~powershell
.\install-server-windows.ps1 -BinaryPath .\sslguard-server.exe `
  -Listen 0.0.0.0:8443 `
  -ServerNames sslguard.example.com `
  -DataDir C:\ProgramData\SSLGuard\Server `
  -TlsCert C:\ProgramData\SSLGuard\Server\certs\fullchain.pem `
  -TlsKey C:\ProgramData\SSLGuard\Server\certs\privkey.pem `
  -Http01Port 80
~~~

The default generated certificate automatically includes the active LAN IP addresses, so Agents can use an address such as `192.168.22.249` without manually deleting certificate files. If the machine's active interface addresses change, the next server start refreshes missing SANs while retaining the existing server private key and Agent CA. You can set `-ServerNames` to an explicit comma-separated DNS/IP list when you need fixed names; if you use a custom TLS certificate, its SAN must contain the exact DNS name/IP used by Agents. Existing installations that still have the old default `127.0.0.1:8443` are migrated to `0.0.0.0:8443` on the next installer run; custom listener addresses are preserved. Allow inbound TCP 8443 in Windows Defender Firewall (Advanced Security → Inbound Rules → New Rule → Port → TCP 8443 → Allow), limiting the rule to the required private/domain network profiles and source addresses. When updating an installation with a custom data directory, also pass its existing `-DataDir` value if you explicitly supply configuration options because that rebuilds the service command line.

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

The check validates listener host/port and HTTP-01 port syntax, generated-certificate server-name syntax, and data-directory type, TLS certificate/key matching, certificate validity dates, Subject Alternative Names, and server-auth EKU when specified. It does not create or modify service data. It warns if a non-loopback listener uses the generated self-signed certificate or private-network probing is enabled. It does not verify external DNS/firewall reachability or certificate-chain trust from remote clients.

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

When no configuration parameters are supplied, the installer preserves the existing service command line and data directory, except that it migrates the old default `--listen=127.0.0.1:8443` to `--listen=0.0.0.0:8443` and removes the old default `--server-names=localhost,127.0.0.1` so the generated certificate can discover current LAN addresses. Custom listener addresses are preserved. If the service was running, it is stopped for the binary replacement and restarted; if it was stopped, it remains stopped. Supplying any configuration parameter rebuilds the command line from the documented defaults plus the supplied values.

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

- The default listener binds to all interfaces on TCP 8443. Restrict inbound access with Windows Defender Firewall and use a trusted TLS certificate for browser access in production.
- HTTP-01 requires inbound TCP port 80 on the public validation path. If another service owns that port, use a dedicated listener and proxy/forward the ACME challenge path.
- The service restarts automatically after an unexpected process failure. Windows Service Control Manager controls start, stop, and automatic startup.
- The server is not installed as a Windows service by the Agent installer; use this separate server installer.
