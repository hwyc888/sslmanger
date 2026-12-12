package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func TestBackupToCreatesConsistentSnapshot(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.db")
	store, err := Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.CreateDomain(domain.Domain{
		ID: "domain-backup", Hostname: "example.com", Port: 443, SNI: "example.com", CreatedAt: now,
	}); err != nil {
		store.Close()
		t.Fatal(err)
	}

	backupPath := filepath.Join(dir, "snapshot.db")
	if err := store.BackupTo(backupPath); err != nil {
		store.Close()
		t.Fatalf("create SQLite snapshot: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot permissions=%#o, want 0600", info.Mode().Perm())
	}

	snapshot, err := Open(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	domains, err := snapshot.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 || domains[0].Hostname != "example.com" {
		t.Fatalf("snapshot domains=%#v", domains)
	}
	if err := snapshot.IntegrityCheck(); err != nil {
		t.Fatalf("snapshot integrity check: %v", err)
	}
}

func TestBackupToRefusesToOverwriteDestination(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	path := filepath.Join(dir, "existing.db")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.BackupTo(path); err == nil {
		t.Fatal("expected existing backup destination to be rejected")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep" {
		t.Fatalf("existing destination was modified: %q", got)
	}
}
