package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRotateVaultKeyPreservesSourceAndPublishesVerifiedDirectory(t *testing.T) {
	sourceDir := createBackupFixture(t)
	oldKey, err := os.ReadFile(filepath.Join(sourceDir, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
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
