package storage_test

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestReencryptVaultSecretsRotatesAllStoredSecretTypes(t *testing.T) {
	dir := t.TempDir()
	oldVault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(filepath.Join(dir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	certificateID := "rotation-certificate"
	privateKey := []byte("certificate-private-key")
	dnsToken := []byte("dns-provider-token")
	privateEncrypted, err := oldVault.Encrypt(security.ManagedCertificatePrivateKeyPurpose(certificateID), privateKey)
	if err != nil {
		t.Fatal(err)
	}
	dnsEncrypted, err := oldVault.Encrypt(security.ManagedCertificateDNSCredentialPurpose(certificateID), dnsToken)
	if err != nil {
		t.Fatal(err)
	}
	certificate := domain.ManagedCertificate{
		ID: certificateID, Domains: []string{"example.com"}, CA: "manual", Email: "admin@example.com",
		Challenge: "manual", Subject: "CN=example.com", Issuer: "CN=Example CA", SerialNumber: "01",
		FingerprintSHA256: "AABB", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Status: "active", LastIssuedAt: now, CreatedAt: now, UpdatedAt: now,
		CertificatePEM: []byte("certificate-pem"), IssuerPEM: []byte("issuer-pem"),
		PrivateKeyEncrypted: privateEncrypted, DNSCredentialEncrypted: dnsEncrypted,
	}
	if err := store.SaveManagedCertificate(certificate); err != nil {
		t.Fatal(err)
	}
	certificate.UpdatedAt = now.Add(time.Minute)
	if err := store.SaveManagedCertificate(certificate); err != nil {
		t.Fatal(err)
	}

	accountKey, err := oldVault.Encrypt(security.ACMEAccountKeyPurposeWithEAB("https://acme.example/directory", "admin@example.com", "rotation-order-kid"), []byte("acme-account-key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveACMEAccount(domain.ACMEAccount{
		CAURL: "https://acme.example/directory", Email: "admin@example.com", EABKid: "rotation-order-kid",
		PrivateKeyEncrypted: accountKey, RegistrationJSON: []byte("{}"), UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := notifications.New(store, oldVault).SaveSettings(notifications.Update{
		Enabled: true, WebhookURL: "https://example.test/hook", WebhookToken: "notification-secret",
	}); err != nil {
		t.Fatal(err)
	}

	newKey, err := security.GenerateVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	defer zeroTestBytes(newKey)
	newVault, err := security.NewVaultFromKey(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReencryptVaultSecrets(oldVault, newVault); err != nil {
		t.Fatalf("re-encrypt stored secrets: %v", err)
	}
	if err := acme.New(store, newVault, 80).ValidateStoredSecrets(); err != nil {
		t.Fatalf("validate new Vault data: %v", err)
	}
	bundle, err := acme.New(store, newVault, 80).GetBundle(certificateID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bundle.PrivateKeyPEM, privateKey) {
		t.Fatalf("rotated certificate key=%q", bundle.PrivateKeyPEM)
	}
	settings, err := notifications.New(store, newVault).GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !settings.WebhookTokenConfigured {
		t.Fatal("rotated notification token is not configured")
	}
	if err := acme.New(store, oldVault, 80).ValidateStoredSecrets(); err == nil {
		t.Fatal("old Vault key must not decrypt the rotated database")
	}
}

func TestReencryptVaultSecretsRollsBackOnAnyInvalidCiphertext(t *testing.T) {
	dir := t.TempDir()
	oldVault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(filepath.Join(dir, "rollback.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()

	validCiphertext, err := oldVault.Encrypt(security.ACMEAccountKeyPurpose("https://a.example/directory", "a@example.com"), []byte("valid-account-key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveACMEAccount(domain.ACMEAccount{
		CAURL: "https://a.example/directory", Email: "a@example.com",
		PrivateKeyEncrypted: validCiphertext, RegistrationJSON: []byte("{}"), UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveACMEAccount(domain.ACMEAccount{
		CAURL: "https://z.example/directory", Email: "z@example.com",
		PrivateKeyEncrypted: []byte("corrupt-ciphertext"), RegistrationJSON: []byte("{}"), UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	newKey, err := security.GenerateVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	defer zeroTestBytes(newKey)
	newVault, err := security.NewVaultFromKey(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReencryptVaultSecrets(oldVault, newVault); err == nil {
		t.Fatal("expected corrupt ciphertext to abort key rotation")
	}

	accounts, err := store.ListACMEAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 2 {
		t.Fatalf("ACME account count=%d, want 2", len(accounts))
	}
	plain, err := oldVault.Decrypt(security.ACMEAccountKeyPurposeWithEAB(accounts[0].CAURL, accounts[0].Email, accounts[0].EABKid), accounts[0].PrivateKeyEncrypted)
	if err != nil || !bytes.Equal(plain, []byte("valid-account-key")) {
		t.Fatalf("transaction did not roll back first account ciphertext: plain=%q err=%v", plain, err)
	}
	if _, err := newVault.Decrypt(security.ACMEAccountKeyPurpose(accounts[0].CAURL, accounts[0].Email), accounts[0].PrivateKeyEncrypted); err == nil {
		t.Fatal("failed rotation partially committed new-key ciphertext")
	}
}

func zeroTestBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

// Required private keys cannot be silently skipped during rotation.
func TestReencryptVaultSecretsRejectsEmptyRequiredKey(t *testing.T) {
	dir := t.TempDir()
	oldVault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(filepath.Join(dir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SaveACMEAccount(domain.ACMEAccount{
		CAURL: "https://acme.example/directory", Email: "empty@example.com",
		PrivateKeyEncrypted: []byte{}, RegistrationJSON: []byte("{}"), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	newVault, err := security.NewVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReencryptVaultSecrets(oldVault, newVault); err == nil {
		t.Fatal("empty required key must abort rotation")
	}
}
