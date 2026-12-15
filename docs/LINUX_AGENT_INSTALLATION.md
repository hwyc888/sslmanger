# Linux Agent installation and domestic distribution compatibility

SSLGuard Agent is a native Linux service. The supported deployment model is a systemd service; no PowerShell, desktop GUI, Python runtime, or Node.js runtime is required on the managed server.

## Supported CPU architectures

| Linux architecture | Release package | Status |
|---|---|---|
| x86_64 / AMD64 | `sslguard-VERSION-linux-amd64.tar.gz` | Standard release |
| AArch64 / ARM64 | `sslguard-VERSION-linux-arm64.tar.gz` | Standard release |
| LoongArch64 | `sslguard-VERSION-linux-loong64.tar.gz` | Build/compatibility validation required before production rollout |

The release pipeline cross-compiles the server, Agent, updater and backup utility for each published architecture. Use the package matching the output of `uname -m`: `x86_64`, `aarch64`, or `loongarch64`.

## Distribution compatibility

The installer detects `/etc/os-release` for diagnostics and uses systemd rather than distro-specific package-manager commands. The intended compatibility set includes:

- Ubuntu and Debian
- Rocky Linux, AlmaLinux and CentOS Stream
- openEuler
- Kylin / 银河麒麟 Server
- UnionTech UOS / 统信 UOS Server
- Anolis OS
- Alibaba Cloud Linux
- TencentOS Server

A distribution is compatible when it provides a running systemd system manager, Linux/AMD64 or ARM64 (and a separately validated LoongArch64 build), POSIX shell, standard account-management utilities, and a supported Go runtime binary. The installer deliberately does not assume `apt`, `dnf`, or `yum`, and does not automatically install operating-system packages.

**Validation status:** CI exercises the real service lifecycle on Ubuntu and compiles the published CPU targets. The other listed distributions are compatibility targets, not a claim that every release/SP/CPU combination has already passed physical-machine acceptance. Before a production rollout, validate the exact vendor distribution release and kernel/systemd version on a representative host.

Non-systemd-only systems (for example, OpenRC-only or SysVinit-only installations) are not supported by this service package.

## Distribution acceptance status

The openEuler official minimal container job checks Server/Agent/Updater binary runtime only because it omits account-management tools. Kylin Server and UnionTech UOS container jobs exercise both Agent and Server installer compatibility with a test-only `systemctl` stub. None of these containers boots a real systemd manager, so they are not vendor or hardware certification.

Before production rollout, complete the real-host service, reboot, heartbeat, Nginx deployment/rollback and upgrade checks in [Linux distribution acceptance](LINUX_DISTRO_ACCEPTANCE.md). Use the read-only `scripts/collect-linux-distro-acceptance.sh` report to record the exact OS release, CPU architecture, kernel/systemd versions and file permissions without exposing private key contents.


## First installation

1. Download the complete Linux release archive that matches the host architecture.
2. Extract it on the target server.
3. Run the installer as root:

   ```sh
   sudo ./install-agent-linux.sh
   ```

4. Enter the SSLGuard control-center HTTPS URL, one-time enrollment token, and Agent display name when prompted. The enrollment token is hidden while typing.
5. If the control center uses a public/system-trusted TLS certificate, leave the server CA path empty. If it uses SSLGuard's self-signed certificate, provide the verified `agent-ca.crt` path. Never copy `agent-ca.key`.
6. The installer enrolls the Agent as the restricted `sslguard` account, protects the mTLS identity, installs the Agent/updater and systemd unit, enables the service, and starts it.

The installer uses:

- Agent binary and updater: `/var/lib/sslguard-agent/bin/`
- Agent identity/configuration: `/var/lib/sslguard-agent/`
- systemd unit: `/etc/systemd/system/sslguard-agent.service`
- Nginx certificate and backup directories: `/etc/sslguard/certs` and `/etc/sslguard/backups`
- compatibility symlink: `/usr/local/bin/sslguard-agent`

The Agent runs as the unprivileged `sslguard` user. The enrollment token is not saved. The Agent private key and config remain inside the Agent data directory with restrictive ownership and permissions.

## Nginx deployment permissions

The Agent can report heartbeats and receive management tasks without Nginx installed. Nginx certificate deployment additionally requires the `sudo` package and `visudo` so the installer can validate a restricted allowlist for exactly `/usr/sbin/nginx -t` and `/usr/bin/systemctl reload nginx`.

If `sudo` or `visudo` is absent, Agent installation continues with a warning, but Nginx deployment remains unavailable until the distribution's sudo package is installed and the restricted rule is provisioned. The installer never grants arbitrary root shell access.

## Verify

```sh
systemctl status sslguard-agent
journalctl -u sslguard-agent -f
```

The service should be enabled for automatic startup. In the SSLGuard console, open **Resource Management → Server Nodes** and wait for the first authenticated heartbeat. A running systemd unit does not by itself prove network reachability; verify DNS, firewall rules, TLS trust and system clock if the node stays offline.

## Upgrade

Extract the newer complete archive for the same architecture and rerun:

```sh
sudo ./install-agent-linux.sh
```

The installer preserves the existing Agent ID, mTLS identity, server CA trust and configuration. If the service was running, it is restarted. If it was stopped, the stopped state is preserved.

## Uninstall

```sh
sudo ./uninstall-agent-linux.sh
```

The uninstaller removes the service, program binaries and Nginx sudoers allowlist while preserving Agent identity/configuration and certificate deployment data. It does not purge credentials or deployed certificates.
