package backup

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

// RotateVaultKey creates a protected pre-rotation backup, restores it to a
// staging directory, re-encrypts every Vault-protected database value there,
// validates the new key, and publishes the new directory only after success.
// The source Vault key and logical database contents are preserved.
func RotateVaultKey(sourceDir, targetDir, backupPath string, passphrase []byte) error {
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}
	sourceDir, err := filepath.Abs(sourceDir)
	if err != nil {
		return err
	}
	targetDir, err = filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	if sourceDir == targetDir {
		return fmt.Errorf("rotation target must be a new directory separate from the source")
	}
	if err := ensureOutsideDataDir(sourceDir, targetDir); err != nil {
		return fmt.Errorf("rotation target: %w", err)
	}
	if err := ensureOutsideDataDir(targetDir, backupPath); err != nil {
		return fmt.Errorf("backup output: %w", err)
	}
	if err := ensureNewPath(targetDir); err != nil {
		return err
	}
	if err := Create(sourceDir, backupPath, passphrase); err != nil {
		return fmt.Errorf("create pre-rotation backup: %w", err)
	}

	parent := filepath.Dir(targetDir)
	stagingRoot, err := os.MkdirTemp(parent, ".sslguard-rotate-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stagingRoot)
	stagingDir := filepath.Join(stagingRoot, "data")

	if err := Restore(backupPath, stagingDir, passphrase); err != nil {
		return fmt.Errorf("prepare rotation staging directory: %w", err)
	}
	if err := rotateRestoredDirectory(stagingDir); err != nil {
		return err
	}
	if err := publishDataDirectory(stagingDir, targetDir); err != nil {
		return fmt.Errorf("publish rotated data directory: %w", err)
	}
	return nil
}

func rotateRestoredDirectory(dataDir string) error {
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		return err
	}
	defer func() {
		if store != nil {
			_ = store.Close()
		}
	}()

	oldVault, err := security.NewVault(dataDir)
	if err != nil {
		return err
	}
	newKey, err := security.GenerateVaultKey()
	if err != nil {
		return err
	}
	defer zeroBytes(newKey)
	newVault, err := security.NewVaultFromKey(newKey)
	if err != nil {
		return err
	}
	if oldVault.KeyID() == newVault.KeyID() {
		return fmt.Errorf("generated Vault key unexpectedly matches the current key")
	}
	if err := store.ReencryptVaultSecrets(oldVault, newVault); err != nil {
		return fmt.Errorf("re-encrypt Vault-protected data: %w", err)
	}
	if err := validateVaultData(store, newVault); err != nil {
		return fmt.Errorf("validate rotated Vault data: %w", err)
	}
	if err := store.IntegrityCheck(); err != nil {
		return fmt.Errorf("validate rotated database: %w", err)
	}
	if err := store.WriteAudit("local-maintenance", "vault.key.rotate", "vault", "success", time.Now().UTC()); err != nil {
		return fmt.Errorf("record key rotation audit: %w", err)
	}

	// Never publish the updated SQLite file itself: old ciphertext can remain
	// in its free pages or WAL. VACUUM INTO copies only live database contents.
	compactedPath := filepath.Join(dataDir, ".rotated.db")
	if err := store.BackupTo(compactedPath); err != nil {
		return fmt.Errorf("compact rotated database: %w", err)
	}
	if err := store.Close(); err != nil {
		return err
	}
	store = nil
	dbPath := filepath.Join(dataDir, "sslguard.db")
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm", dbPath + "-journal"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove retired staging database: %w", err)
		}
	}
	if err := os.Rename(compactedPath, dbPath); err != nil {
		return fmt.Errorf("install compacted staging database: %w", err)
	}
	if err := replaceVaultKey(dataDir, newKey); err != nil {
		return fmt.Errorf("write rotated Vault key: %w", err)
	}

	persistedVault, err := security.NewVault(dataDir)
	if err != nil {
		return err
	}
	verifyStore, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		return err
	}
	if err := validateVaultData(verifyStore, persistedVault); err != nil {
		_ = verifyStore.Close()
		return fmt.Errorf("validate persisted Vault key: %w", err)
	}
	if err := verifyStore.IntegrityCheck(); err != nil {
		_ = verifyStore.Close()
		return fmt.Errorf("validate compacted database: %w", err)
	}
	return verifyStore.Close()
}

func validateVaultData(store *storage.Store, vault *security.Vault) error {
	if err := acme.New(store, vault, 80).ValidateStoredSecrets(); err != nil {
		return err
	}
	if _, err := notifications.New(store, vault).GetSettings(); err != nil {
		return err
	}
	return store.ValidateApprovalPayloads(vault)
}

func replaceVaultKey(dataDir string, key []byte) error {
	path := filepath.Join(dataDir, "vault.key")
	tempPath := filepath.Join(dataDir, ".vault.key.rotate.tmp")
	file, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(key); err != nil {
		file.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		_ = os.Remove(tempPath)
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return os.Chmod(path, 0600)
}
