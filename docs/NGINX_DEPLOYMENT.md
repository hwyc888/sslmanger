# SSLGuard Linux Nginx deployment

This is the first Nginx deployment integration. It deploys one managed certificate to one Linux Agent and one concrete SNI hostname. It does not edit Nginx virtual-host files.

## 1. Prepare the Nginx virtual host

Install Nginx and configure the HTTPS server block to use the SSLGuard-managed paths for the hostname. For `example.com`:

~~~nginx
server {
    listen 443 ssl;
    server_name example.com;

    ssl_certificate     /etc/sslguard/certs/example.com/fullchain.pem;
    ssl_certificate_key /etc/sslguard/certs/example.com/privkey.pem;

    # Keep the rest of your existing site configuration here.
}
~~~

The certificate directory name is the selected concrete hostname. For a wildcard certificate, select a real hostname covered by that wildcard (for example, `app.example.com`).

Nginx must already have a usable certificate at these paths if it needs to be running before the first SSLGuard deployment. Existing certificates at these paths are backed up before replacement. For an existing private key, make it readable by the restricted Agent group so it can create a protected backup: `sudo chgrp sslguard /etc/sslguard/certs/example.com/privkey.pem && sudo chmod 0640 /etc/sslguard/certs/example.com/privkey.pem`.

## 2. Install the Linux Agent

Download and extract the Linux release archive matching the host CPU architecture (AMD64 or ARM64; LoongArch64 availability is subject to its build/compatibility validation). Run the interactive installer as root:

~~~bash
sudo ./install-agent-linux.sh
~~~

The installer detects the Linux distribution and CPU architecture, checks for a running systemd manager, and prompts for the control-center HTTPS URL, one-time enrollment token, Agent name, and optional server CA certificate. The token is hidden while typing. For a self-signed control-center certificate, provide the verified `agent-ca.crt`; never copy `agent-ca.key`.

On first installation it creates the restricted `sslguard` account, enrolls the Agent, protects the mTLS identity, installs the Agent/updater binaries and systemd unit, and enables/starts the service. The Agent runs as the unprivileged `sslguard` user. The installer validates a sudoers allowlist for exactly `/usr/sbin/nginx -t` and `/usr/bin/systemctl reload nginx` when `sudo` and `visudo` are installed. If those packages are absent, heartbeat enrollment still works, but Nginx deployment requires installing the distribution's sudo package first.

It installs:

- `/var/lib/sslguard-agent` — Agent identity and configuration.
- `/var/lib/sslguard-agent/bin` — Agent and updater executables.
- `/etc/sslguard/certs` — deployed Nginx certificate files.
- `/etc/sslguard/backups` — previous certificate files.

Check the service and first heartbeat:

~~~bash
systemctl status sslguard-agent
journalctl -u sslguard-agent -f
~~~

### Upgrade and uninstall

For upgrades, extract the newer archive for the same CPU architecture and rerun the installer:

~~~bash
sudo ./install-agent-linux.sh
~~~

The installer preserves `/var/lib/sslguard-agent/agent.json`, the mTLS identity, server CA trust, certificate files, backups, and the existing enabled/disabled service state. If the service was active, it is restarted with the new binary.

To uninstall the Agent service and binaries:

~~~bash
sudo ./uninstall-agent-linux.sh
~~~

Uninstall removes the systemd unit, binary, and Nginx sudoers allowlist. It deliberately preserves `/var/lib/sslguard-agent`, `/etc/sslguard`, and the `sslguard` system user/group so the Agent can be reinstalled without losing its identity or deployment data.

The systemd unit enables `ProtectSystem=strict` and allows writes only to the Agent data directory and SSLGuard certificate/backup directories. `NoNewPrivileges` is intentionally not enabled because the two allowlisted commands use sudo; no other command is permitted by the sudoers rule.

## 3. Create a deployment from SSLGuard

In the SSLGuard console:

1. Select a Linux Agent.
2. Select an active managed certificate.
3. Enter a concrete server name covered by the certificate.
4. Keep the verification address at `127.0.0.1` if Nginx listens locally, or enter the address that reaches this Nginx instance.
5. Use the HTTPS listener port (normally `443`) and create the task.

The verification connection uses the selected server name for SNI and hostname validation. It also compares the served leaf certificate SHA-256 fingerprint with the certificate being deployed. A staging or otherwise untrusted certificate will fail normal system trust verification.

## 4. Deployment and rollback behavior

The Agent performs this fixed sequence:

1. Validate the certificate/private-key pair, hostname coverage, validity dates and expected SHA-256 fingerprint.
2. Back up any existing `fullchain.pem` and `privkey.pem` in a Agent-private backup directory (mode 0700).
3. Atomically replace the two certificate files (`0644` for the certificate and `0600` for the private key).
4. Run `nginx -t`.
5. Run `systemctl reload nginx`.
6. Connect to the configured verification address with SNI and verify the served certificate fingerprint.

If the configuration test, reload or TLS verification fails, the Agent restores the previous files and attempts `nginx -t` and a reload with the restored certificate. The task is marked failed and the error is shown in the task queue. Backups are retained; review and manage their retention according to local policy.

## 5. Security boundaries and current limitations

- Certificate private keys are not stored in the SQLite Agent task queue. The Agent fetches them separately over mTLS, and the server releases them only when the caller's Agent identity, task ID, active lease and lease token all match.
- The Agent writes only under `/etc/sslguard/certs` and `/etc/sslguard/backups`; the task payload cannot choose file paths or command arguments. The private key is stored with owner-only permissions, and the Agent's sudo access is limited to the two fixed Nginx operations.
- Nginx virtual-host configuration is prepared by an administrator; SSLGuard does not edit `nginx.conf` or site files.
- This integration targets Linux with systemd and an Nginx service named `nginx`.
- The Windows Agent, Apache and Caddy deployment paths are not included in this release.
- CI runs isolated rollback tests, a real-Nginx integration smoke test, and an end-to-end systemd/sudoers smoke test. The latter installs the real Agent allowlist, runs the deployment code as the unprivileged `sslguard` user, verifies that only `nginx -t` and `systemctl reload nginx` are permitted, checks a trusted certificate is served, then deploys a certificate from an untrusted CA and verifies that the real reload path restores the previous certificate. Production-host firewall, service-account, and CA acceptance are still required.
