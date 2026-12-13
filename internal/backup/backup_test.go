package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestEncryptedBackupRestorePreservesVaultProtectedData(t *testing.T) {
	sourceDir := createBackupFixture(t)
	passphrase := []byte("correct horse battery staple")
	backupPath := filepath.Join(t.TempDir(), "sslguard-backup.enc")
	if err := Create(sourceDir, backupPath, passphrase); err != nil {
		t.Fatalf("create backup: %v", err)
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions=%#o, want 0600", info.Mode().Perm())
	}

	targetDir := filepath.Join(t.TempDir(), "restored-data")
	if err := Restore(backupPath, targetDir, passphrase); err != nil {
		t.Fatalf("restore backup: %v", err)
	}
	assertRestoredSecrets(t, targetDir)
	for _, name := range []string{"admin.token", "enrollment.token", "agent-ca.crt", "agent-ca.key", "vault.key", security.AgentTaskSigningKeyFile, "sslguard.db"} {
		if err := requireRegularFile(filepath.Join(targetDir, name)); err != nil {
			t.Errorf("restored %s: %v", name, err)
		}
	}
}

func TestRestoreAcceptsLegacyBackupWithoutTaskSigningKeyWhenNoTasksAreSigned(t *testing.T) {
	sourceDir := createBackupFixture(t)
	if err := os.Remove(filepath.Join(sourceDir, security.AgentTaskSigningKeyFile)); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(t.TempDir(), "legacy-backup.enc")
	if err := Create(sourceDir, backupPath, []byte("correct horse battery staple")); err != nil {
		t.Fatalf("create legacy-compatible backup: %v", err)
	}
	targetDir := filepath.Join(t.TempDir(), "legacy-restored")
	if err := Restore(backupPath, targetDir, []byte("correct horse battery staple")); err != nil {
		t.Fatalf("restore legacy-compatible backup: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(targetDir, security.AgentTaskSigningKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("legacy backup unexpectedly created a task signing key: %v", err)
	}
}

func TestBackupRejectsMissingTaskSigningKeyWhenSignedTasksExist(t *testing.T) {
	dataDir := createBackupFixture(t)
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.CreateAgent(domain.Agent{
		ID: "agent-backup-signing", Name: "backup-signing", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "signed-task", AgentID: "agent-backup-signing", Kind: "agent.ping",
		Payload: []byte(`{}`), Signature: "test-signature", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dataDir, security.AgentTaskSigningKeyFile)); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(t.TempDir(), "missing-task-key.enc")
	if err := Create(dataDir, backupPath, []byte("correct horse battery staple")); err == nil {
		t.Fatal("backup without the signing key must fail when signed tasks exist")
	}
}

func TestRestoreRejectsWrongPassphraseAndDamagedBackup(t *testing.T) {
	sourceDir := createBackupFixture(t)
	backupPath := filepath.Join(t.TempDir(), "sslguard-backup.enc")
	if err := Create(sourceDir, backupPath, []byte("correct horse battery staple")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wrong-passphrase", "damaged"} {
		path := backupPath
		passphrase := []byte("correct horse battery staple")
		if name == "wrong-passphrase" {
			passphrase = []byte("incorrect horse battery staple")
		} else {
			content, err := os.ReadFile(backupPath)
			if err != nil {
				t.Fatal(err)
			}
			content[len(content)-1] ^= 0x80
			path = filepath.Join(t.TempDir(), "damaged.enc")
			if err = os.WriteFile(path, content, 0600); err != nil {
				t.Fatal(err)
			}
		}
		target := filepath.Join(t.TempDir(), name)
		if err := Restore(path, target, passphrase); err == nil {
			t.Errorf("restore %s: expected failure", name)
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Errorf("restore %s created target directory despite failure: %v", name, err)
		}
	}
}

func TestBackupRefusesUnsafeDestinations(t *testing.T) {
	dataDir := createBackupFixture(t)
	passphrase := []byte("correct horse battery staple")
	if err := Create(dataDir, filepath.Join(dataDir, "backup.enc"), passphrase); err == nil {
		t.Fatal("backup inside the data directory must be rejected")
	}
	existing := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(existing, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(existing, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Restore(filepath.Join(t.TempDir(), "missing.enc"), existing, passphrase); err == nil {
		t.Fatal("restore into an existing directory must be rejected")
	}
	got, err := os.ReadFile(marker)
	if err != nil || string(got) != "keep" {
		t.Fatalf("existing restore target was changed: %q, %v", got, err)
	}
}

func TestBackupRejectsShortPassphrase(t *testing.T) {
	if err := validatePassphrase([]byte("short")); err == nil {
		t.Fatal("expected short passphrase to be rejected")
	}
}

func createBackupFixture(t *testing.T) string {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := security.EnsureAuthority(dataDir); err != nil {
		t.Fatal(err)
	}
	if _, err := security.EnsureAgentTaskSigningKey(dataDir); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"admin.token":      "admin-token-for-backup-tests-0123456789",
		"enrollment.token": "enrollment-token-for-backup-tests-0123456789",
	} {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	vault, err := security.NewVault(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificateID := "certificate-backup-test"
	privateKey := []byte("managed-certificate-private-key")
	dnsToken := []byte("cloudflare-dns-token")
	privateKeyEncrypted, err := vault.Encrypt("managed-certificate-key:"+certificateID, privateKey)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	dnsCredentialEncrypted, err := vault.Encrypt("managed-certificate-dns:"+certificateID, dnsToken)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	certificate := domain.ManagedCertificate{
		ID: certificateID, Domains: []string{"example.com"}, CA: "manual", Email: "admin@example.com",
		Challenge: "manual", Subject: "CN=example.com", Issuer: "CN=Example CA",
		SerialNumber: "01", FingerprintSHA256: "AABB", NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), Status: "active", LastIssuedAt: now, CreatedAt: now,
		UpdatedAt: now, CertificatePEM: []byte("certificate-pem"), IssuerPEM: []byte("issuer-pem"),
		PrivateKeyEncrypted: privateKeyEncrypted, DNSCredentialEncrypted: dnsCredentialEncrypted,
	}
	if err := store.SaveManagedCertificate(certificate); err != nil {
		store.Close()
		t.Fatal(err)
	}
	certificate.UpdatedAt = now.Add(time.Minute)
	if err := store.SaveManagedCertificate(certificate); err != nil {
		store.Close()
		t.Fatal(err)
	}
	accountKey, err := vault.Encrypt("acme-account-key:https://acme.example/directory:admin@example.com", []byte("acme-account-private-key"))
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.SaveACMEAccount(domain.ACMEAccount{
		CAURL: "https://acme.example/directory", Email: "admin@example.com",
		PrivateKeyEncrypted: accountKey, RegistrationJSON: []byte("{}"), UpdatedAt: now,
	}); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if _, err := notifications.New(store, vault).SaveSettings(notifications.Update{
		Enabled: true, WebhookURL: "https://example.test/sslguard", WebhookToken: "webhook-secret",
	}); err != nil {
		store.Close()
		t.Fatal(err)
	}
	approvalPayload, err := vault.Encrypt("approval:approval-backup-test", []byte(`{"domains":["example.com"],"dnsApiToken":"approval-dns-token"}`))
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.CreateApprovalRequest(domain.ApprovalRequest{
		ID: "approval-backup-test", Action: "acme.issue", Resource: "example.com", Summary: "ACME issuance",
		RequesterID: "operator-backup-test", RequesterName: "Backup Test", Status: "pending",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), PayloadEncrypted: approvalPayload,
	}); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	return dataDir
}

func assertRestoredSecrets(t *testing.T, dataDir string) {
	t.Helper()
	vault, err := security.NewVault(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	service := acme.New(store, vault, 80)
	if err := service.ValidateStoredSecrets(); err != nil {
		t.Fatalf("validate restored ACME and certificate secrets: %v", err)
	}
	if err := store.ValidateApprovalPayloads(vault); err != nil {
		t.Fatalf("validate restored approval payloads: %v", err)
	}
	bundle, err := service.GetBundle("certificate-backup-test")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bundle.PrivateKeyPEM, []byte("managed-certificate-private-key")) {
		t.Fatalf("restored private key=%q", bundle.PrivateKeyPEM)
	}
	versions, err := store.ListManagedCertificateVersionSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 {
		t.Fatalf("restored certificate version count=%d, want 1", len(versions))
	}
	versionKey, err := vault.Decrypt("managed-certificate-key:certificate-backup-test", versions[0].PrivateKeyEncrypted)
	if err != nil || !bytes.Equal(versionKey, []byte("managed-certificate-private-key")) {
		t.Fatalf("restored version private key=%q, err=%v", versionKey, err)
	}
	accounts, err := store.ListACMEAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 {
		t.Fatalf("restored ACME account count=%d, want 1", len(accounts))
	}
	accountKey, err := vault.Decrypt("acme-account-key:"+accounts[0].CAURL+":"+accounts[0].Email, accounts[0].PrivateKeyEncrypted)
	if err != nil || !bytes.Equal(accountKey, []byte("acme-account-private-key")) {
		t.Fatalf("restored ACME account key=%q, err=%v", accountKey, err)
	}
	settings, err := notifications.New(store, vault).GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !settings.WebhookTokenConfigured {
		t.Fatal("restored notification webhook token is not configured")
	}
}
