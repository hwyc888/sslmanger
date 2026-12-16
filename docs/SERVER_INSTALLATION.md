# Linux server installation

This package installs SSLGuard as a systemd service running under the unprivileged `sslguard-server` account.

## Linux distribution and CPU compatibility

The Linux server release is built for AMD64, ARM64 and LoongArch64. The installer is systemd-based and does not depend on `apt`, `dnf`, or `yum`. Its intended distribution compatibility set includes Ubuntu, Debian, Rocky Linux, AlmaLinux, CentOS Stream, openEuler, Kylin Server, UnionTech UOS Server, Anolis OS, Alibaba Cloud Linux and TencentOS Server.

A target host must provide a running systemd manager and the standard Linux account-management and file-installation utilities. The CI service-lifecycle acceptance currently runs on Ubuntu; cross-compilation checks verify the published CPU architectures. Vendor distribution releases and kernel/systemd combinations outside the CI host still require representative-machine acceptance before production certification. Non-systemd-only systems are not supported by these service installers.


## Install

Run from the Linux release package directory:

~~~bash
sudo sh ./install-server-linux.sh
~~~

The installer places the binary at `/usr/local/bin/sslguard-server`, installs the systemd unit, creates `/var/lib/sslguard-server`, and creates `/etc/sslguard/server.env` if it does not already exist. Re-running the installer is safe for upgrades: the existing environment file, Vault, CA identity, database, and admin token are preserved. If the service was active, the installer restarts it with the new binary; otherwise its existing stopped state is preserved.

## Configure before first start

Edit `/etc/sslguard/server.env`. Defaults listen on all IPv4 interfaces and use a locally generated server certificate whose SANs include the host name and active non-loopback IPv4 addresses:

~~~ini
SSLGUARD_LISTEN=0.0.0.0:8443
SSLGUARD_SERVER_NAMES=
SSLGUARD_HTTP01_PORT=80
SSLGUARD_TLS_CERT=
SSLGUARD_TLS_KEY=
SSLGUARD_ALLOW_PRIVATE_PROBES=false
~~~

The default `0.0.0.0` listener accepts IPv4 connections on every interface. Restrict TCP/8443 with the host and network firewalls to the management and Agent networks; do not expose it directly to untrusted networks. Leave `SSLGUARD_SERVER_NAMES` empty to auto-detect the machine hostname and active IPv4 addresses. The public CA certificate used by Agents is `/var/lib/sslguard-server/agent-ca.crt`; copy only this certificate (never `agent-ca.key`) to each Agent through a trusted channel. Set server names explicitly when Agents will connect through a DNS alias, load balancer, or another address not assigned to this host. If the machine's active IP addresses change, the generated server certificate is refreshed on restart under the same Agent CA, so enrolled Agents retain CA trust. Set both TLS paths or leave both empty to use the generated local certificate. For public deployments, use a trusted TLS certificate and a DNS name covered by its SANs. The server service runs with `CAP_NET_BIND_SERVICE` so the ACME HTTP-01 listener can bind port 80. If another web server already owns port 80, configure the HTTP-01 port and reverse-proxy/forward the public challenge path to that listener.

If using a custom TLS key, place it in `/etc/sslguard/server/`, make the directory accessible to group `sslguard-server`, and set the key to `root:sslguard-server` with mode `0640`. Do not make private keys world-readable.

Keep `SSLGUARD_ALLOW_PRIVATE_PROBES=false` unless private-network probing is explicitly required and its SSRF implications are understood.

## Configuration preflight

The systemd unit runs a read-only `--check-config` preflight before every service start, using the same values from `/etc/sslguard/server.env`. It checks listener host/port and HTTP-01 port syntax, server-name syntax when using the generated certificate, and the data-directory type, and custom TLS certificate/key matching, validity dates, Subject Alternative Names, and server-auth EKU when specified.

You can also run the check manually after editing the environment file. Pass the same values configured in that file:

~~~bash
sudo -u sslguard-server /usr/local/bin/sslguard-server --check-config \
  --listen=0.0.0.0:8443 \
  --data-dir=/var/lib/sslguard-server \
  --server-names= \
  --http-01-port=80 \
  --allow-private-probes=false
~~~

For a custom TLS certificate, add `--tls-cert=/etc/sslguard/server/fullchain.pem` and `--tls-key=/etc/sslguard/server/privkey.pem`. The check does not create directories, tokens, keys, or the database. It warns when a non-loopback listener uses the generated certificate or private-network probing is enabled. The generated certificate is signed by the private SSLGuard Agent CA: Agents using it must be given a trusted copy of `agent-ca.crt` and must connect through a hostname or IP listed in the certificate. The check does not verify external DNS/firewall reachability or whether remote clients trust the certificate chain and hostname.

After reviewing configuration, enable and start the service:

~~~bash
sudo systemctl enable --now sslguard-server
sudo systemctl status sslguard-server
sudo journalctl -u sslguard-server -f
~~~

The bootstrap administrator token is created in `/var/lib/sslguard-server/admin.token` on first start. The independent Ed25519 Agent task signing key is stored as `/var/lib/sslguard-server/task-signing.key`; protect it and include it in encrypted backups. Agents pin its public key on first task poll. Read and store the administrator token securely; do not copy it into shell history or source control. See [Signed Agent task payloads](AGENT_TASK_SIGNING.md) for upgrade and key-recovery behavior.

## Upgrade

Copy the new `sslguard-server` binary into the release package directory and rerun:

~~~bash
sudo sh ./install-server-linux.sh ./sslguard-server
~~~

The installer preserves customized values in `/etc/sslguard/server.env` and all data under `/var/lib/sslguard-server`. It migrates only the exact previous defaults (`127.0.0.1:8443` and `localhost`) to the all-interface listener and automatic SAN detection; operator-customized values remain unchanged. If the service was active, it is stopped for the atomic binary replacement and restarted after `systemctl daemon-reload`.

## Uninstall

Remove the service and binary while preserving state:

~~~bash
sudo sh ./uninstall-server-linux.sh
~~~

This removes the systemd unit and binary but preserves the Vault key, Agent CA, task-signing key, database, admin token, environment settings, and custom TLS files so the server can be reinstalled safely.

To permanently delete server state and TLS configuration, explicitly run:

~~~bash
sudo sh ./uninstall-server-linux.sh --purge-data
~~~

That command deletes `/var/lib/sslguard-server`, `/etc/sslguard/server.env`, and `/etc/sslguard/server`. It is destructive and cannot be undone. The `sslguard-server` user and group are preserved.

## Automated service acceptance

CI exercises the server installer on a real Ubuntu systemd runner. The smoke test starts the service and checks the HTTPS health endpoint, upgrades both active and inactive services, verifies that existing data and environment settings survive uninstall, reinstalls from preserved state, and finally checks the explicit data-purge path. This validates the systemd lifecycle but does not replace production-host firewall, TLS, or ACME acceptance.

## Windows

Windows Server supports a native `SSLGuardServer` service installer and uninstaller. See [Windows Server installation](WINDOWS_SERVER_INSTALLATION.md) for service setup, upgrade, and data-preserving uninstall instructions.
