package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestBackupRestoreRoundTrip(t *testing.T) {
	sourceDir := t.TempDir()
	if _, err := security.EnsureAuthority(sourceDir); err != nil {
		t.Fatal(err)
	}
	vault, err := security.NewVault(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(filepath.Join(sourceDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	notificationService := notifications.New(store, vault)
	_, err = notificationService.SaveSettings(notifications.Update{
		Enabled:     true,
		WebhookURL:  "https://hooks.example.com/sslguard",
		WebhookToken: "backup-secret-webhook-token",
	})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	adminToken := []byte(strings.Repeat("a", 64))
	enrollmentToken := []byte(strings.Repeat("e", 64))
	if err := os.WriteFile(filepath.Join(sourceDir, "admin.token"), adminToken, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "enrollment.token"), enrollmentToken, 0600); err != nil {
		t.Fatal(err)
	}

	passphrase := []byte("correct horse battery staple")
	backupPath := filepath.Join(t.TempDir(), "sslguard-backup.enc")
	if err := Create(sourceDir, backupPath, passphrase); err != nil {
		t.Fatal(err)
	}
	backupBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(backupBytes, []byte("backup-secret-webhook-token")) {
		t.Fatal("backup leaked the notification secret in plaintext")
	}
	if bytes.Contains(backupBytes, adminToken) || bytes.Contains(backupBytes, enrollmentToken) {
		t.Fatal("backup leaked an access token in plaintext")
	}

	targetDir := filepath.Join(t.TempDir(), "restored-data")
	if err := Restore(backupPath, targetDir, passphrase); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sslguard.db", "vault.key", "agent-ca.crt", "agent-ca.key", "admin.token", "enrollment.token"} {
		if _, err := os.Stat(filepath.Join(targetDir, name)); err != nil {
			t.Fatalf("restored file %s is missing: %v", name, err)
		}
	}
	restoredStore, err := storage.Open(filepath.Join(targetDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	restoredVault, err := security.NewVault(targetDir)
	if err != nil {
		restoredStore.Close()
		t.Fatal(err)
	}
	settings, err := notifications.New(restoredStore, restoredVault).GetSettings()
	if err != nil {
		restoredStore.Close()
		t.Fatal(err)
	}
	if !settings.WebhookTokenConfigured || settings.WebhookURL != "https://hooks.example.com/sslguard" {
		restoredStore.Close()
		t.Fatalf("restored notification settings are incomplete: %+v", settings)
	}
	if err := restoredStore.IntegrityCheck(); err != nil {
		restoredStore.Close()
		t.Fatal(err)
	}
	if err := restoredStore.Close(); err != nil {
		t.Fatal(err)
	}

	wrongTarget := filepath.Join(t.TempDir(), "wrong-passphrase-restore")
	if err := Restore(backupPath, wrongTarget, []byte("incorrect horse battery staple")); err == nil {
		t.Fatal("restore succeeded with an incorrect passphrase")
	}
	if _, err := os.Stat(wrongTarget); !os.IsNotExist(err) {
		t.Fatalf("failed restore created target directory: %v", err)
	}
}

func TestRestoreNeverOverwritesExistingDirectory(t *testing.T) {
	target := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(target, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	err := Restore("does-not-need-to-be-read.enc", target, []byte("correct horse battery staple"))
	if err == nil {
		t.Fatal("restore unexpectedly accepted an existing target directory")
	}
	value, readErr := os.ReadFile(sentinel)
	if readErr != nil || string(value) != "keep" {
		t.Fatalf("existing target was modified: value=%q error=%v", value, readErr)
	}
}

func TestBackupRejectsShortPassphrase(t *testing.T) {
	if err := Create(t.TempDir(), filepath.Join(t.TempDir(), "backup.enc"), []byte("short")); err == nil {
		t.Fatal("backup accepted a short passphrase")
	}
}
