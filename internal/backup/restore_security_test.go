package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestBackupRejectsSymlinkAliasesForOutputContainment(t *testing.T) {
	dataDir := createBackupFixture(t)
	alias := filepath.Join(t.TempDir(), "data-alias")
	if err := os.Symlink(dataDir, alias); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}

	passphrase := []byte("correct horse battery staple")
	outputs := []struct {
		dataDir string
		output  string
	}{
		{dataDir: alias, output: filepath.Join(dataDir, "nested", "backup.enc")},
		{dataDir: dataDir, output: filepath.Join(alias, "nested", "backup.enc")},
	}
	for _, item := range outputs {
		if err := Create(item.dataDir, item.output, passphrase); err == nil {
			t.Fatalf("backup output %q was accepted inside the real data directory", item.output)
		}
	}
	if _, err := os.Lstat(filepath.Join(dataDir, "nested")); !os.IsNotExist(err) {
		t.Fatalf("rejected backup created a directory inside the data directory: %v", err)
	}
}

func TestRestoreRejectsArchivePathTraversal(t *testing.T) {
	parent := t.TempDir()
	archivePath := filepath.Join(parent, "payload.zip")
	entries := []archiveEntry{{
		name: "../../escape.txt",
		data: []byte("must not escape the restore staging directory"),
		mode: 0600,
	}}
	if err := writeArchive(archivePath, entries); err != nil {
		t.Fatal(err)
	}
	passphrase := []byte("correct horse battery staple")
	backupPath := filepath.Join(parent, "malicious.enc")
	if err := encryptFile(archivePath, backupPath, passphrase); err != nil {
		t.Fatal(err)
	}

	targetDir := filepath.Join(parent, "restored")
	if err := Restore(backupPath, targetDir, passphrase); err == nil {
		t.Fatal("restore accepted a path-traversal archive entry")
	}
	for _, path := range []string{targetDir, filepath.Join(parent, "escape.txt")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("failed restore created %q: %v", path, err)
		}
	}
}

func TestRestoreRejectsInvalidApprovalPayloads(t *testing.T) {
	dataDir := createBackupFixture(t)
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.CreateApprovalRequest(domain.ApprovalRequest{
		ID: "approval-invalid-backup-test", Action: "acme.issue", Resource: "example.com",
		RequesterID: "operator-backup-test", RequesterName: "Backup Test", Status: "pending",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), PayloadEncrypted: []byte("invalid-ciphertext"),
	}); err != nil {
		store.Close()
		t.Fatal(err)
	}

	tempDir := t.TempDir()
	snapshotPath := filepath.Join(tempDir, "sslguard.db")
	if err := store.BackupTo(snapshotPath); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	entries := []archiveEntry{{name: "sslguard.db", path: snapshotPath, mode: 0600}}
	for _, name := range requiredFiles {
		if err := appendFileEntry(&entries, dataDir, name, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"admin.token", "enrollment.token", security.AgentTaskSigningKeyFile} {
		if err := appendFileEntry(&entries, dataDir, name, false); err != nil {
			t.Fatal(err)
		}
	}
	archivePath := filepath.Join(tempDir, "payload.zip")
	if err := writeArchive(archivePath, entries); err != nil {
		t.Fatal(err)
	}
	passphrase := []byte("correct horse battery staple")
	backupPath := filepath.Join(tempDir, "invalid-approval.enc")
	if err := encryptFile(archivePath, backupPath, passphrase); err != nil {
		t.Fatal(err)
	}

	targetDir := filepath.Join(t.TempDir(), "restored")
	if err := Restore(backupPath, targetDir, passphrase); err == nil {
		t.Fatal("restore accepted a database with an invalid encrypted approval payload")
	}
	if _, err := os.Lstat(targetDir); !os.IsNotExist(err) {
		t.Fatalf("failed restore published a target directory: %v", err)
	}
}
