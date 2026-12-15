# Linux distribution compatibility acceptance

This runbook separates three different levels of evidence. They must not be conflated:

1. **Cross-compilation** proves the Go toolchain can produce a binary for a CPU architecture.
2. **Container smoke** exercises Agent/Server installers against openEuler, Kylin and UOS user spaces with a stub for `systemctl`. The openEuler minimal image receives the required account-management tools and systemd unit directory during test setup. It does not boot systemd or prove kernel/service-manager behavior.
3. **Physical/VM host acceptance** runs the real installer on the target distribution, starts the real systemd service, and verifies heartbeat, certificate deployment, restart, upgrade and rollback.

A distribution is not production-certified until level 3 passes for the exact OS release, CPU architecture and relevant hardware/kernel combination.

## CI container smoke matrix

The `linux-distro-container-smoke` workflow job runs AMD64 Agent/Server installer tests in all three container user spaces:

| Distribution image | Image source | What this proves |
|---|---|---|
| openEuler 24.03 LTS SP3 | Official openEuler image | Full Server/Agent installer user-space smoke after provisioning shadow/util-linux and the systemd unit directory; systemctl is stubbed |
| Kylin Server V10 SP3 | Community-maintained container image | Kylin V10 SP3 user-space smoke only |
| UnionTech UOS Server V20 1070 | Community-maintained container image | UOS V20 1070 user-space smoke only |

For all three distributions, the installer container test verifies:

- Agent, updater and Server binaries execute on the image architecture.
- Required account-management and filesystem tools are available.
- The Agent installer creates the restricted `sslguard` account and group; the Server installer creates the separate `sslguard-server` account and group.
- Agent and Server data-directory ownership and permissions are correct.
- The Agent and updater are installed with executable permissions.
- Both systemd units contain the expected unprivileged service identity and filesystem sandboxing.
- The compatibility symlink is installed.
- A second Agent installer run preserves existing Agent configuration, and a second Server installer run preserves its environment file.
- The Server `--check-config` preflight succeeds under the unprivileged Server account.
- The enrollment token is not left behind.
- The test-only Agent `--skip-enrollment` path and the Server installer do not start or enable a service.

**Limitations:** the smoke test injects a `systemctl` stub because ordinary containers do not boot a systemd system manager. It does not test a real systemd daemon, reboot persistence, SELinux/AppArmor policy, vendor kernel behavior, Nginx reload, or a real mTLS heartbeat. The Kylin and UOS images are community-maintained test images, not vendor certification images.

## Physical or VM acceptance matrix

Record the exact edition, service pack, CPU vendor/model, architecture, kernel and systemd versions. Do not mark a family-wide compatibility claim based on one release.

| Target | Required first host test | Current evidence |
|---|---|---|
| openEuler 24.03 LTS SP3 x86_64 | Real systemd service lifecycle and Agent heartbeat | Container smoke only; host acceptance pending |
| openEuler 24.03 LTS SP3 aarch64 | ARM64 runtime and service lifecycle | Cross-build; host acceptance pending |
| openEuler LoongArch64 | Native Agent/updater execution and service lifecycle | Cross-build; native host acceptance pending |
| Kylin Server V10 SP3 x86_64 | Vendor OS host install and service lifecycle | Community container smoke only; host acceptance pending |
| Kylin Server V10 ARM64 | Vendor OS host install and service lifecycle | Host acceptance pending |
| UnionTech UOS Server V20 1070 x86_64 | Vendor OS host install and service lifecycle | Community container smoke only; host acceptance pending |
| UnionTech UOS Server V20 ARM64 | Vendor OS host install and service lifecycle | Host acceptance pending |

Other vendor releases, service packs and CPU variants require separate acceptance records.

## Run the host diagnostics

After installing the Agent on the target machine, run this read-only report script as an administrator/root user:

~~~sh
sudo sh ./collect-linux-distro-acceptance.sh > sslguard-linux-acceptance-report.txt
~~~

The report includes OS metadata, CPU architecture, kernel/systemd versions, service state, required command availability, Agent version, service account and file permission metadata. It does **not** read `agent.json`, private keys, enrollment tokens, Vault contents or certificate contents.

Review the report before sharing it. It may still reveal OS release details, service state and internal filesystem paths.

## Required real-host test sequence

1. Install from the matching AMD64, ARM64 or LoongArch64 release archive using `sudo ./install-agent-linux.sh`.
2. Confirm the first-time HTTPS enrollment succeeds and the one-time token is not echoed or retained.
3. Confirm `sslguard-agent.service` is enabled and active after reboot.
4. Confirm the node appears online in **Resource Management → Server Nodes** and its authenticated heartbeat continues.
5. On a test hostname, deploy a managed certificate to Nginx; verify `nginx -t`, reload, live TLS fingerprint and rollback behavior.
6. Upgrade to a newer Agent package; confirm the Agent ID, mTLS identity, server CA trust and service state are preserved.
7. Exercise a failed update/startup and confirm the previous Agent binary is restored.
8. Uninstall only in a disposable test environment; confirm identity and certificate data are preserved as documented.

A test that has not reached all applicable steps remains pending. If the target is not an Nginx server, mark the Nginx deployment subtest as not applicable rather than passed.

## Container image references

- Official openEuler images: https://hub.docker.com/r/openeuler/openeuler
- Kylin V10 SP3 community image used for smoke testing: https://hub.docker.com/r/opstool/kylin
- UOS Server V20 community image used for smoke testing: https://hub.docker.com/r/macrosan/uos

The community images are used only to exercise the userspace installer path. For production certification, use a licensed vendor installation image or a representative physical/virtual machine supplied by the operator or vendor.
