package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestRotateVaultKeyPreservesSourceAndPublishesVerifiedDirectory(t *testing.T) {
	sourceDir := createBackupFixture(t)
	oldKey, err := os.ReadFile(filepath.Join(sourceDir, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	oldVault, err := security.NewVaultFromKey(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	oldValues := rotationCiphertexts(t, sourceDir)
	passphrase := []byte("correct horse battery staple")
	targetDir := filepath.Join(t.TempDir(), "rotated-data")
	backupPath := filepath.Join(t.TempDir(), "pre-rotation.enc")

	if err := RotateVaultKey(sourceDir, targetDir, backupPath, passphrase); err != nil {
		t.Fatalf("rotate Vault key: %v", err)
	}
	newKey, err := os.ReadFile(filepath.Join(targetDir, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldKey, newKey) {
		t.Fatal("rotated Vault key must differ from the source key")
	}
	sourceKeyAfter, err := os.ReadFile(filepath.Join(sourceDir, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sourceKeyAfter, oldKey) {
		t.Fatal("source data directory Vault key was modified")
	}
	assertRestoredSecrets(t, sourceDir)
	assertRestoredSecrets(t, targetDir)

	newVault, err := security.NewVaultFromKey(newKey)
	if err != nil {
		t.Fatal(err)
	}
	newValues := rotationCiphertexts(t, targetDir)
	for i, item := range newValues {
		if _, err := oldVault.Decrypt(item.purpose, item.ciphertext); err == nil {
			t.Fatalf("old Vault decrypted rotated secret %d", i)
		}
		before, err := oldVault.Decrypt(oldValues[i].purpose, oldValues[i].ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		after, err := newVault.Decrypt(item.purpose, item.ciphertext)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("rotated secret %d changed or could not be decrypted", i)
		}
		zeroBytes(before)
		zeroBytes(after)
	}
	// Inspect the published database and any sidecars, not just live SQL rows.
	for _, name := range []string{"sslguard.db", "sslguard.db-wal", "sslguard.db-shm", "sslguard.db-journal"} {
		raw, err := os.ReadFile(filepath.Join(targetDir, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for i, item := range oldValues {
			if bytes.Contains(raw, item.ciphertext) {
				t.Fatalf("%s contains retired ciphertext %d", name, i)
			}
		}
	}
	store, err := storage.Open(filepath.Join(targetDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	logs, err := store.ListAuditLogs(10)
	closeErr := store.Close()
	if err != nil || closeErr != nil || len(logs) == 0 || logs[0].Action != "vault.key.rotate" || logs[0].Actor != "local-maintenance" || logs[0].Result != "success" {
		t.Fatal("rotated database lacks a successful maintenance audit record")
	}

	preRotationDir := filepath.Join(t.TempDir(), "pre-rotation-restore")
	if err := Restore(backupPath, preRotationDir, passphrase); err != nil {
		t.Fatalf("restore pre-rotation backup: %v", err)
	}
	backupKey, err := os.ReadFile(filepath.Join(preRotationDir, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backupKey, oldKey) {
		t.Fatal("pre-rotation backup does not contain the original Vault key")
	}
	assertRestoredSecrets(t, preRotationDir)
}

func TestRotateVaultKeyRejectsExistingOrUnsafeTargets(t *testing.T) {
	sourceDir := createBackupFixture(t)
	passphrase := []byte("correct horse battery staple")
	backupPath := filepath.Join(t.TempDir(), "pre-rotation.enc")

	existingTarget := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(existingTarget, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(existingTarget, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RotateVaultKey(sourceDir, existingTarget, backupPath, passphrase); err == nil {
		t.Fatal("rotation must reject an existing target directory")
	}
	got, err := os.ReadFile(marker)
	if err != nil || string(got) != "keep" {
		t.Fatalf("existing target was modified: %q, %v", got, err)
	}

	insideSource := filepath.Join(sourceDir, "rotated")
	if err := RotateVaultKey(sourceDir, insideSource, filepath.Join(t.TempDir(), "backup.enc"), passphrase); err == nil {
		t.Fatal("rotation target inside the source directory must be rejected")
	}
	if _, err := os.Lstat(insideSource); !os.IsNotExist(err) {
		t.Fatalf("unsafe rotation target was created: %v", err)
	}
}

// Keep the order stable across the source and restored databases.
type rotationSecret struct {
	purpose string
	ciphertext []byte
}

func rotationCiphertexts(t *testing.T, dataDir string) []rotationSecret {
	t.Helper()
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cert, err := store.GetManagedCertificate("certificate-backup-test")
	if err != nil {
		t.Fatal(err)
	}
	versions, err := store.ListManagedCertificateVersionSecrets()
	if err != nil || len(versions) != 1 {
		t.Fatal("expected one certificate version")
	}
	accounts, err := store.ListACMEAccounts()
	if err != nil || len(accounts) != 1 {
		t.Fatal("expected one ACME account")
	}
	notification, err := store.GetNotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := store.GetApprovalRequest("approval-backup-test")
	if err != nil {
		t.Fatal(err)
	}
	keyPurpose := security.ManagedCertificatePrivateKeyPurpose(cert.ID)
	dnsPurpose := security.ManagedCertificateDNSCredentialPurpose(cert.ID)
	return []rotationSecret{
		{keyPurpose, cert.PrivateKeyEncrypted},
		{dnsPurpose, cert.DNSCredentialEncrypted},
		{keyPurpose, versions[0].PrivateKeyEncrypted},
		{dnsPurpose, versions[0].DNSCredentialEncrypted},
		{security.ACMEAccountKeyPurpose(accounts[0].CAURL, accounts[0].Email), accounts[0].PrivateKeyEncrypted},
		{security.NotificationSettingsPurpose, notification},
		{"approval:"+approval.ID, approval.PayloadEncrypted},
	}
}
