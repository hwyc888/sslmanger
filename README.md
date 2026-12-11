# SSLGuard

SSLGuard is an independent SSL/TLS certificate management control center for Windows and Linux environments. The project follows the `SSLGuard Software Development Technical Specification (Codex Execution Edition)` as its architecture baseline.

## Current implementation status

**Release: 0.1.0 — foundation milestone, not the complete V1.0 product.**

Implemented in this milestone:

- Go control center with SQLite persistence.
- Administrator bearer-token bootstrap.
- Domain registration and asynchronous public TLS certificate discovery.
- Certificate metadata: subject, issuer, SAN, serial number, SHA-256 fingerprint, validity period and chain verification result.
- SSRF protection: private, loopback, link-local and reserved IP ranges are blocked by default. Private probing requires the explicit `--allow-private-probes` option.
- Agent enrollment with one-time tokens, locally generated ECDSA key pair and server-issued client certificate.
- Agent mTLS heartbeat and task polling foundation.
- React/TypeScript management console.
- Windows and Linux cross-build workflow.

Not yet implemented and therefore **not enabled in this release**:

- ACME certificate issuance and renewal (lego integration).
- DNS provider plugins and commercial CA integrations.
- Certificate deployment tasks to Nginx, Apache, Caddy or IIS.
- Production certificate replacement, TLS post-deployment verification and rollback.
- Full RBAC, key rotation UI, notification providers and Agent auto-upgrade.

Do not use 0.1.0 as an unattended production certificate-renewal system. Those capabilities will be delivered in subsequent phases with integration tests and rollback verification.

## Quick start (Windows)

1. Extract the Windows release package.
2. Start the control center:

```powershell
.\sslguard-server.exe --listen 127.0.0.1:8443 --data-dir .\data
```

3. On first start, copy the administrator bearer token and one-time Agent enrollment token from the console output. Keep both secret.
4. Open `https://localhost:8443`. The default server certificate is signed by the local SSLGuard CA. For a browser without a trust warning, install `data\agent-ca.crt` into the appropriate trusted root store, or configure a certificate from a trusted CA using `--tls-cert` and `--tls-key`.
5. Enter the administrator token in the web console.
6. Add a domain to discover its currently presented public certificate.

The default listener binds to loopback only. For a remote control center, explicitly configure the listen address, a trusted TLS certificate, firewall policy and server name:

```powershell
.\sslguard-server.exe --listen 0.0.0.0:8443 --data-dir C:\ProgramData\SSLGuard --server-names sslguard.example.com --tls-cert C:\certs\fullchain.pem --tls-key C:\certs\privkey.pem
```

## Agent enrollment

For the built-in self-signed control-center certificate, copy the control center CA certificate (`agent-ca.crt`) to the target server through a trusted channel and verify its SHA-256 fingerprint from the server startup log.

```powershell
.\sslguard-agent.exe enroll --server https://sslguard.example.com:8443 --token ONE_TIME_TOKEN --name web-01 --server-ca .\agent-ca.crt --data-dir C:\ProgramData\SSLGuard\Agent
.\sslguard-agent.exe run --config C:\ProgramData\SSLGuard\Agent\agent.json
```

When the control center uses a publicly trusted TLS certificate, omit `--server-ca` so the Agent uses the operating system trust store. The Agent client certificate is stored locally with restricted file permissions and is used for mTLS.

The current Agent reports heartbeat and polls an empty task queue. Certificate installation tasks are not yet active in 0.1.0.

## Linux

```bash
./sslguard-server --listen 127.0.0.1:8443 --data-dir ./data
./sslguard-agent enroll --server https://sslguard.example.com:8443 --token ONE_TIME_TOKEN --name linux-web-01 --server-ca ./agent-ca.crt --data-dir /var/lib/sslguard-agent
./sslguard-agent run --config /var/lib/sslguard-agent/agent.json
```

A systemd unit template is provided under `deployments/systemd/`. Review paths and service-user permissions before enabling it.

## Build

The GitHub Actions workflow builds Windows AMD64 and Linux AMD64 server and Agent binaries, runs tests and uploads release artifacts. Go 1.25.14 is used in CI. The SQLite driver is pure Go (no CGO dependency).

Local build requires Go 1.25.14 and the dependencies in `go.mod`:

```bash
go test ./...
go vet ./...
go build -trimpath -o dist/sslguard-server ./cmd/server
go build -trimpath -o dist/sslguard-agent ./cmd/agent
```

## Security notes

- Never expose the bootstrap tokens or private keys in logs, screenshots or issue reports.
- Use a trusted TLS certificate for a remotely accessible control center.
- Enrollment tokens are one-time; additional tokens can be generated from the authenticated Agent page/API and expire after 15 minutes.
- Public TLS discovery is read-only. A domain name alone does not grant access to its private key or the server that hosts it.
- Private IP probing is disabled by default to reduce SSRF risk.
- The Agent does not provide arbitrary shell or PowerShell execution.

## License

MIT. See `LICENSE`.
