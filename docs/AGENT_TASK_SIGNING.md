# Signed Agent task payloads

SSLGuard signs every Agent task with a dedicated Ed25519 key. This protects task integrity independently of the TLS transport and makes a database-only payload modification detectable by the Agent.

## Signed envelope

The server signs a versioned canonical envelope containing:

- Task ID.
- Target Agent ID.
- Allowlisted task kind.
- Exact JSON payload bytes.
- Task creation timestamp.

The signature does not include the per-claim lease token. Lease tokens remain short-lived, are generated for every claim, and are required by the certificate-material and completion endpoints.

The Agent verifies the signature and confirms that the task's Agent ID matches its own identity before executing any task. The server also verifies the stored task signature again before releasing certificate/private-key material. The Agent CA private key is not reused for task signing.

## Key storage and trust bootstrap

The server creates `task-signing.key` in its data directory on first start. It is an independent Ed25519 private key and is stored with restrictive file permissions. On Windows, protect the server data directory using the installer-created SYSTEM/Administrators ACL.

The public key is returned by the task-poll endpoint over the already authenticated HTTPS/mTLS connection. On its first successful poll, the Agent stores that public key in `agent.json`. Subsequent polls require the server to present the same public key. A changed or invalid key causes the Agent to stop before executing tasks.

This is trust-on-first-use pinning: protect the control-center TLS trust anchor and verify the server certificate fingerprint during initial enrollment. The task-signing key does not replace TLS or mTLS.

## Upgrade sequence and compatibility

1. Upgrade the SSLGuard Server first. The server creates or loads `task-signing.key`, signs legacy unsigned task records once, and begins requiring the signed-task protocol.
2. Manually upgrade each Linux and Windows Agent once to version `0.7.0` or later using the normal platform installer. This release adds the updater helper; existing Agent identity and `agent.json` are preserved.
3. On the Agent's first poll after upgrade, the public key is pinned automatically if it was not already pinned. Later polls verify the pin and each task signature.
4. Confirm the Agent reports online and can execute a signed `agent.ping` task before scheduling deployments.

An older Agent that does not advertise the signed-task protocol receives HTTP 426 and cannot claim tasks. Queued tasks remain queued until that Agent is upgraded; the server does not silently fall back to unsigned task delivery.

## Backup, restore, and key loss

Encrypted backups include `task-signing.key` when it exists. Restore and Vault rotation preserve it so already pinned Agents continue to trust the same server key.

Legacy backups created before task signing remain restorable if their database contains no signed tasks. If a database contains signed tasks but `task-signing.key` is missing, backup/restore and server startup fail closed. Restore the matching key from a protected backup; do not generate a replacement key over a database containing signatures made by the old key.

Task-signing-key rotation is not automated in this release. Do not delete or replace the key as routine maintenance. A future rotation procedure must explicitly distribute and pin the replacement public key to every Agent.

## Security boundary

Signatures detect task ID, Agent, kind, payload, or creation-time changes and prevent a valid task envelope from being reassigned to another Agent. The mTLS lease-token checks still control task claiming, certificate retrieval, and completion.

Signatures do not protect against a fully compromised control-center process or a compromised Agent host. The public key is not secret; the private signing key must be protected like other control-plane identity material.
