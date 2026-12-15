# Secure Agent updates

SSLGuard supports Bootstrap-Admin-initiated upgrades for Linux/AMD64 and Windows/AMD64 Agents. The Agent downloads only its standalone executable from the official SSLGuard GitHub Release, verifies the SHA-256 digest against the signed upgrade task, and delegates replacement to a separate updater helper.

## Bootstrap an existing Agent once

Automatic upgrades require Agent version `0.7.0` or later because earlier signed-task Agents do not contain the updater helper. Install the first updater-capable release manually with the normal Linux installer or the Windows `SSLGuard-Agent-Setup.exe` from the complete Windows AMD64 ZIP (see [Windows Agent installation](WINDOWS_AGENT_INSTALLATION.md)). The installer preserves `agent.json`, the mTLS identity, the pinned task-signing key, and the server CA trust. The server rejects remote upgrade requests for Agents that report a version older than `0.7.0` or no valid version.

After this one-time bootstrap, subsequent releases can be queued through the upgrade API.

## Authorize an upgrade

First download the release assets and verify the Sigstore signature on `SHA256SUMS` using the instructions in [Release and artifact verification](RELEASE_PROCESS.md). Do not copy a digest from an unverified manifest.

For a Linux Agent, locate the manifest entry named:

```text
sslguard-agent-VERSION-linux-amd64
```

For a Windows Agent, use:

```text
sslguard-agent-VERSION-windows-amd64.exe
```

Copy the corresponding 64-character SHA-256 digest from the verified manifest. Then ask the control center to queue the upgrade:

```bash
curl --fail --request POST \
  "https://CONTROL-CENTER:8443/api/v1/agents/AGENT_ID/upgrade" \
  --header "Authorization: Bearer BOOTSTRAP_ADMIN_TOKEN" \
  --header "Content-Type: application/json" \
  --data '{"version":"VERSION","sha256":"VERIFIED_SHA256"}'
```

The endpoint requires the Bootstrap Admin token. It accepts only a strict `MAJOR.MINOR.PATCH` version and a SHA-256 digest, rejects unsupported platforms and downgrades, and refuses to queue a second active upgrade for the same Agent. The server signs the version and digest as an `agent.upgrade` task with its pinned Ed25519 task-signing key. Queueing and completion are audit logged.

## Download and verification

The Agent constructs the release URL itself; the task cannot supply an arbitrary URL, command, path, or script. The download is restricted to HTTPS and GitHub's release asset hosts. Redirects to other hosts or unexpected ports are rejected.

The Agent checks the downloaded executable's SHA-256 digest against the signed task and runs its `version` command before staging it. The standalone Agent executables are included in the release's signed `SHA256SUMS` manifest.

The Agent does not independently verify the Sigstore bundle. The Bootstrap Admin must verify the manifest signature before submitting its digest. The Ed25519 task signature then binds that administrator-authorized digest to the target Agent and release version.

## Linux behavior

The Linux installer places the Agent and updater helper in `/var/lib/sslguard-agent/bin`, owned by the unprivileged `sslguard` service account. The compatibility command `/usr/local/bin/sslguard-agent` points to the managed executable. The systemd unit runs the helper's `prepare` check before starting the Agent.

The helper verifies the signed pending task and downloaded executable, backs up the current binary, and atomically replaces it. The Agent exits so systemd starts the new executable. The first new process must complete its authenticated heartbeat and task poll within 90 seconds. It then confirms the replacement and acknowledges the original leased upgrade task. The systemd startup hook permits one unconfirmed start; if the new process restarts without confirming, the hook restores the previous binary before the next start.

No new root command is added to the Agent's sudoers allowlist. The updater helper runs as the same unprivileged `sslguard` account as the Agent.

For a disposable Linux/systemd host, the repository includes `scripts/test-agent-updater-linux.sh`. Run it as root with the installed updater helper binary to exercise an actual systemd restart after a deliberately failing first start. It verifies that `ExecStartPre` restores the previous binary and that the service returns to active. This is a rollback smoke test, not a full authenticated download/upgrade test. GitHub Actions runs this smoke test on an Ubuntu runner, and signed release publication is gated on its success.

## Windows behavior

The Windows installer places the updater helper beside the Agent in `%ProgramFiles%\SSLGuard`. The service runs as LocalSystem and its protected Agent data directory remains under `%ProgramData%\SSLGuard\Agent`.

The Agent launches a detached updater worker and watchdog while leaving the signed task leased. The worker waits for the service to stop, backs up and replaces the executable, and restarts the service. The new Agent completes its first authenticated heartbeat and poll, confirms the replacement, and only then acknowledges the original task. The worker waits for this confirmation. If the service stops or fails to confirm within 90 seconds, the worker restores the previous executable. A detached watchdog also recovers an interrupted replacement, and the Windows SCM failure command invokes rollback if the new service process exits unexpectedly. Hosted Windows CI exercises both the SCM failure-command rollback and the watchdog's 180-second timeout fallback after an interrupted replacement, checking that the previous executable and Agent configuration are restored.

## Data preservation and limitations

- `agent.json`, the mTLS certificate and private key, the pinned task-signing public key, and the server CA file are not replaced by an update.
- Only the Agent executable is updated. The updater helper is installed by the platform installer and remains unchanged during an Agent update.
- Failed updates retain or restore the previous executable; update staging and rollback files are stored under the Agent data directory.
- The current release pipeline supports Linux/AMD64 and Windows/AMD64 only.
- Upgrades are explicitly authorized by a Bootstrap Admin. Automatic background discovery of new releases is not enabled.
- If the task-signing key pin is absent or invalid, the Agent refuses to stage the update.
- Production-host acceptance must test both successful upgrades and forced startup failures before enabling this feature on customer hosts.
