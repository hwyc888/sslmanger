# Release and artifact verification

SSLGuard publishes versioned Windows and Linux AMD64 packages from semantic-version Git tags. The release workflow runs only after the UI build, installer syntax checks, Go tests, vet, Windows/Linux cross-builds, Pebble ACME/DNS-01/EAB, Nginx/IIS and service/updater acceptance jobs, and the Cosign local sign/verify smoke test succeed.

## Prepare a release

Before creating a release tag:

1. Merge the release changes into `main` and confirm the main-branch CI run is green.
2. Complete the required manual acceptance for the release scope using `PRODUCTION_ACCEPTANCE.md`. CI does not prove production CA issuance, target-host IIS/Nginx rollback, mail delivery, or customer Webhook operation.
3. Update the release version and status in `README.md` and `docs/IMPLEMENTATION_STATUS.md`.
4. Review the release notes and confirm the platform packages contain the expected installers and deployment guides.
5. Create and push an annotated semantic-version tag from the verified `main` commit:

~~~bash
git checkout main
git pull --ff-only origin main
git tag -a v0.7.0 -m "SSLGuard v0.7.0"
git push origin v0.7.0
~~~

Only `vMAJOR.MINOR.PATCH` tags trigger a published release. The tag value is embedded in the Server and Agent binaries. Non-tag CI builds use the current development baseline version 0.7.0 so CI artifacts can be used to bootstrap the updater-capable Agent before the first tagged release.

## Published assets

Each release contains:

- `sslguard-VERSION-windows-amd64.zip`: Windows Server, Agent, updater helper, backup utility, PowerShell install/uninstall scripts, and Windows deployment/service guides.
- `sslguard-VERSION-linux-amd64.tar.gz`: Linux Server, Agent, updater helper, backup utility, systemd units, environment template, shell install/uninstall scripts, and Linux deployment/service guides.
- `sslguard-agent-VERSION-linux-amd64` and `sslguard-agent-VERSION-windows-amd64.exe`: standalone Agent executables used by the signed Agent upgrade task.
- `SHA256SUMS`: SHA-256 digests of both platform archives and both standalone Agent executables.
- `SHA256SUMS.sigstore.json`: Sigstore keyless signature bundle for the checksum manifest.

Personal private repositories cannot publish GitHub Artifact Attestations. The workflow still requires checksum verification and Sigstore signing for every release. Public and organization repositories also run the GitHub provenance step.

## Verify the release

Install the Cosign CLI and verify the checksum manifest signature. Replace `VERSION` with the release version:

~~~bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/hwyc888/sslmanger/.github/workflows/build.yml@refs/tags/vVERSION" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
~~~

After the signature is verified, check the downloaded archive and standalone Agent executable digests:

~~~bash
sha256sum -c SHA256SUMS
~~~

For the recovered v0.7.0 and v0.7.1 builds only, use `https://github.com/hwyc888/sslmanger/.github/workflows/recover.yml@refs/heads/recover/0.7` as the certificate identity. The original build runs are listed in each release.

Where GitHub attestations are published, verify the build provenance for each archive with GitHub CLI:

~~~bash
gh attestation verify sslguard-VERSION-linux-amd64.tar.gz --owner hwyc888
gh attestation verify sslguard-VERSION-windows-amd64.zip --owner hwyc888
gh attestation verify sslguard-agent-VERSION-linux-amd64 --owner hwyc888
gh attestation verify sslguard-agent-VERSION-windows-amd64.exe --owner hwyc888
~~~

On Windows, `Get-FileHash .\sslguard-VERSION-windows-amd64.zip -Algorithm SHA256` can be compared with the corresponding entry in `SHA256SUMS` after the signature bundle has been verified with Cosign.

Do not install a package if the signature, attestation, or checksum verification fails. Keep the release tag immutable; publish a new patch version instead of replacing assets for an existing tag.

## Release limitations

- The workflow currently builds AMD64 only.
- The workflow signs the checksum manifest using Sigstore keyless signing. Windows PE files do not have an Authenticode signature.
- A successful release workflow is not a substitute for live acceptance on supported Windows Server/IIS and Linux/Nginx hosts or a real CA account.
## Authorize a remote Agent upgrade

Before queuing an upgrade, verify the Sigstore signature on `SHA256SUMS` and the GitHub build provenance for the target standalone Agent executable. Copy its digest from the verified manifest into the Bootstrap-Admin-only `POST /api/v1/agents/{id}/upgrade` request. The Agent accepts only the official HTTPS GitHub release asset URL constructed from the version and its own OS/architecture; the signed task binds the expected digest to the target Agent. See [Secure Agent updates](AGENT_UPDATES.md).
