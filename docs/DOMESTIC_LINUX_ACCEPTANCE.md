# Domestic Linux real-host acceptance

This runbook separates cross-compilation from actual operating-system compatibility. A successful Go cross-build proves that a target executable was produced; it does not prove that the target distribution can install, start, renew, deploy certificates, or roll back.

## Priority test hosts

Run the same acceptance suite on representative supported vendor systems:

| Priority | Distribution | Required CPU test |
|---|---|---|
| P0 | openEuler Server | x86_64 and AArch64 where available |
| P0 | 银河麒麟 Server | x86_64 and ARM64/FuTeng where available |
| P0 | 统信 UOS Server | x86_64 and ARM64 where available |
| P1 | Anolis OS | x86_64 and ARM64 |
| P1 | Alibaba Cloud Linux | x86_64 and ARM64 |
| P1 | TencentOS Server | x86_64 and ARM64 |
| P1 | 龙芯 Loongnix / LoongArch Linux | LoongArch64 |

Record the exact product edition, release version, service pack, kernel, systemd version, CPU model, and package architecture. Desktop and Server editions must be recorded separately.

## Stage 1: non-destructive host preflight

1. Extract the complete matching Linux package.
2. Run the compatibility checker (does not install services or change system configuration):

   ```sh
   sh ./check-linux-compatibility.sh . ./compatibility-report.txt
   ```

3. Send the generated `compatibility-report.txt` to the SSLGuard project maintainer.

A preflight failure means the current package/host combination is not ready for installation. A warning about sudo/visudo means heartbeat-only operation may work, but the Nginx deployment integration is not ready.

## Stage 2: Agent install and lifecycle

On a disposable test host or approved maintenance window:

1. Generate a short-lived one-time Agent enrollment token in the SSLGuard console.
2. Run `sudo ./install-agent-linux.sh` and complete the interactive enrollment.
3. Confirm the node appears online in **Resource Management → Server Nodes**.
4. Reboot the host and confirm the service returns automatically.
5. Confirm the Agent runs as the unprivileged `sslguard` user and its identity directory is not readable by other users.
6. Upgrade using a package of the same CPU architecture. Confirm the Agent ID, mTLS certificate, CA trust, and service state are preserved.
7. Perform a controlled failed-upgrade/rollback test in a disposable environment.
8. Uninstall and confirm Agent identity/configuration and certificate data are preserved as documented.

Evidence to retain: preflight report, service status, relevant journal logs, Agent version before/after upgrade, Agent ID (not private key), and test result.

## Stage 3: certificate deployment and renewal

For Nginx hosts:

1. Prepare the Nginx virtual host using the documented SSLGuard certificate paths.
2. Confirm the restricted sudoers rule passes `visudo -cf`.
3. Deploy a staging/test certificate.
4. Confirm `nginx -t`, reload, SNI, and live TLS fingerprint verification.
5. Deliberately test a rejected/invalid certificate in a disposable virtual host and verify the previous certificate is restored.
6. Run an authorized ACME staging issuance and renewal cycle; confirm the certificate is updated and the task/audit records are visible.

Do not test failure rollback against a production site without a maintenance window and verified backups.

## Stage 4: vendor-specific acceptance record

For each distribution + CPU combination, record:

- [ ] Preflight passes.
- [ ] Agent enrolls and appears online.
- [ ] Reboot/startup passes.
- [ ] Restricted service account and file permissions pass.
- [ ] Upgrade preserves identity.
- [ ] Failed upgrade rollback passes.
- [ ] Nginx deployment and rollback pass (if Nginx is a target).
- [ ] ACME staging issue/renewal passes.
- [ ] Uninstall preserves the documented data.
- [ ] No SELinux/AppArmor denials or unresolved systemd errors.

A vendor/CPU combination is marked **production verified** only after all applicable checks pass on that actual system. A CI cross-build or Ubuntu container run must never be recorded as vendor physical-host acceptance.

## Current known validation boundary

- Ubuntu systemd lifecycle and Nginx integration are covered by hosted CI.
- Linux AMD64, ARM64 and LoongArch64 server/Agent/updater/backup binaries are cross-compiled in CI.
- openEuler, Kylin, UOS, Anolis, Alibaba Cloud Linux, TencentOS and LoongArch vendor-host acceptance remains pending until the corresponding host reports are reviewed.
- Non-systemd-only systems are outside the current service model.
