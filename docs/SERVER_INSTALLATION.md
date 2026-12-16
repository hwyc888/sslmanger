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

The installer places the binary at `/usr/local/bin/sslguard-server`, installs the systemd unit, creates `/var/lib/sslguard-server`, and creates `/etc/sslguard/server.env` if it does not already exist. Re-running the installer is safe for upgrades: the existing environment file, Vault, CA identity, database, and admin token are preserved. The installer migrates only the old default `SSLGUARD_LISTEN=127.0.0.1:8443` to `0.0.0.0:8443` and the old default `SSLGUARD_SERVER_NAMES=localhost` to automatic SAN discovery; customized values are preserved. If the service was active, the installer restarts it with the new binary; otherwise its existing stopped state is preserved.

## Configure before first start

Edit `/etc/sslguard/server.env`. The default listener binds to all interfaces on TCP 8443. The generated server certificate automatically includes localhost, the machine hostname, and active non-loopback interface IP addresses:

~~~ini
SSLGUARD_LISTEN=0.0.0.0:8443
SSLGUARD_SERVER_NAMES=
SSLGUARD_HTTP01_PORT=80
SSLGUARD_TLS_CERT=
SSLGUARD_TLS_KEY=
SSLGUARD_ALLOW_PRIVATE_PROBES=false
~~~

Leave `SSLGUARD_SERVER_NAMES` empty for automatic hostname and active-interface IP discovery. Set it to an explicit comma-separated DNS/IP list when fixed names are required. If the active interface addresses change, the next server start refreshes missing SANs in the generated leaf certificate while preserving the server private key and Agent CA. If using a custom TLS certificate, its SAN must contain the exact DNS name/IP Agents use.

The Linux installer migrates the old default `127.0.0.1:8443` listener to `0.0.0.0:8443` and the old default `localhost` server-name setting to automatic discovery. Other custom listener and certificate settings are preserved. Allow inbound TCP 8443 only from trusted management networks in the host/network firewall; do not expose the management console directly to the public Internet. For a public deployment, configure a trusted TLS certificate and the intended DNS name. The server service runs with `CAP_NET_BIND_SERVICE` so the ACME HTTP-01 listener can bind port 80. If another web server already owns port 80, configure the HTTP-01 port and reverse-proxy/forward the public challenge path to that listener.

If using a custom TLS key, place it in `/etc/sslguard/server/`, make the directory accessible to group `sslguard-server`, and set the key to `root:sslguard-server` with mode `0640`. Do not make private keys world-readable.

Keep `SSLGUARD_ALLOW_PRIVATE_PROBES=false` unless private-network probing is explicitly required and its SSRF implications are understood.

## Configuration preflight

The systemd unit runs a read-only `--check-config` preflight before every service start, using the same values from `/etc/sslguard/server.env`. It checks listener host/port and HTTP-01 port syntax, server-name syntax when using the generated certificate, and the data-directory type, and custom TLS certificate/key matching, validity dates, Subject Alternative Names, and server-auth EKU when specified.

You can also run the check manually after editing the environment file. Pass the same values configured in that file:

~~~bash
sudo -u sslguard-server /usr/local/bin/sslguard-server --check-config \
  --listen=0.0.0.0:8443 \
  --data-dir=/var/lib/sslguard-server \
  --http-01-port=80 \
  --allow-private-probes=false
~~~

For a custom TLS certificate, add `--tls-cert=/etc/sslguard/server/fullchain.pem` and `--tls-key=/etc/sslguard/server/privkey.pem`. The check does not create directories, tokens, keys, or the database. It warns when a non-loopback listener would use the generated self-signed certificate or private-network probing is enabled. It does not verify external DNS/firewall reachability or whether remote clients trust the certificate chain and hostname.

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

The installer preserves `/etc/sslguard/server.env` and all data under `/var/lib/sslguard-server`. If the service was active, it is stopped for the atomic binary replacement and restarted after `systemctl daemon-reload`.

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
