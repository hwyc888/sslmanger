# Encrypted Backup and Restore

SSLGuard ships a separate `sslguard-backup` utility so recovery does not depend on the control-center HTTP API.

## Prepare a passphrase file

Use a randomly generated passphrase of at least 12 bytes; 20 or more random bytes is recommended. On Linux, restrict the file to its owner:

```sh
umask 077
openssl rand -base64 32 > /root/sslguard-backup.pass
chmod 600 /root/sslguard-backup.pass
```

The utility reads the passphrase from this file and never accepts the passphrase itself as a command-line argument. Do not store the passphrase beside the backup.

## Create a backup

```sh
sslguard-backup backup \
  --data-dir /var/lib/sslguard \
  --output /secure-backups/sslguard-2026-12-12.ssb \
  --passphrase-file /root/sslguard-backup.pass
```

The backup contains a consistent SQLite snapshot plus the Vault key, Agent CA certificate/private key, local token files (or the active token values supplied through the corresponding environment variables), and the generated server TLS certificate/key pair when present.

The archive is encrypted with a key derived using scrypt and AES-256-CTR with HMAC-SHA256 authentication. The backup file is created with owner-only permissions.

## Restore to a new directory

```sh
sslguard-backup restore \
  --backup /secure-backups/sslguard-2026-12-12.ssb \
  --target-dir /var/lib/sslguard-restored \
  --passphrase-file /root/sslguard-backup.pass
```

Restore refuses to use an existing target path and never overwrites an existing data directory. It stages the files in a private temporary directory, authenticates/decrypts the archive, checks the manifest and allowed filenames, then validates:

- SQLite integrity.
- Vault key format and decryption of stored certificate private keys, DNS credentials, historical certificate versions, ACME account keys, and notification settings.
- Agent CA files and any included generated server TLS key pair.

Only after validation succeeds is the restored data directory installed at the new target path. The utility does not switch a running service to the restored directory; stop the service and update its data-directory configuration as a separate, deliberate deployment step.

## Items managed outside the data directory

If TLS certificates/keys are supplied from external paths, back them up separately. Also preserve deployment configuration and any environment variables used for the admin/enrollment tokens or external service configuration. Environment-provided admin/enrollment tokens are included in the encrypted backup as token files, but other environment variables are not.
