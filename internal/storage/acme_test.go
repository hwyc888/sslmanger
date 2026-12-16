package storage

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func TestStoreACMEAccountAndManagedCertificate(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	account := domain.ACMEAccount{
		CAURL: "https://acme.example.test/directory", Email: "admin@example.com",
		PrivateKeyEncrypted: []byte("encrypted-account-key"), RegistrationJSON: []byte(`{"accountURL":"https://acme.example.test/acct/1"}`),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.SaveACMEAccount(account); err != nil {
		t.Fatal(err)
	}
	gotAccount, err := store.GetACMEAccount(account.CAURL, account.Email, account.EABKid)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotAccount.PrivateKeyEncrypted, account.PrivateKeyEncrypted) {
		t.Fatal("ACME account key ciphertext was not persisted")
	}

	secondAccount := account
	secondAccount.EABKid = "wotrus-order-2-kid"
	secondAccount.PrivateKeyEncrypted = []byte("encrypted-account-key-2")
	secondAccount.RegistrationJSON = []byte(`{"accountURL":"https://acme.example.test/acct/2"}`)
	if err := store.SaveACMEAccount(secondAccount); err != nil {
		t.Fatal(err)
	}
	gotSecondAccount, err := store.GetACMEAccount(secondAccount.CAURL, secondAccount.Email, secondAccount.EABKid)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSecondAccount.PrivateKeyEncrypted, secondAccount.PrivateKeyEncrypted) {
		t.Fatal("second EAB account key ciphertext was not isolated")
	}
	accounts, err := store.ListACMEAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 2 {
		t.Fatalf("same CA URL/email with two EAB KIDs should create two ACME accounts, got %d", len(accounts))
	}

	now := time.Now().UTC()
	cert := domain.ManagedCertificate{
		ID: "managed-1", Domains: []string{"example.com", "www.example.com"}, CA: "letsencrypt",
		Email: "admin@example.com", EABKid: "wotrus-order-1-kid", Challenge: "dns-01", DNSProvider: "cloudflare",
		Subject: "CN=example.com", Issuer: "Example Issuer", SerialNumber: "1234",
		FingerprintSHA256: "AABB", NotBefore: now, NotAfter: now.Add(90 * 24 * time.Hour),
		Status: "active", LastIssuedAt: now, CreatedAt: now, UpdatedAt: now,
		CertificatePEM: []byte("certificate"), IssuerPEM: []byte("issuer"),
		PrivateKeyEncrypted: []byte("encrypted-private-key"), DNSCredentialEncrypted: []byte("encrypted-dns-token"),
	}
	if err := store.SaveManagedCertificate(cert); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetManagedCertificate(cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Domains) != 2 || got.Domains[1] != "www.example.com" {
		t.Fatalf("unexpected domains: %#v", got.Domains)
	}
	if !bytes.Equal(got.PrivateKeyEncrypted, cert.PrivateKeyEncrypted) || !bytes.Equal(got.DNSCredentialEncrypted, cert.DNSCredentialEncrypted) {
		t.Fatal("encrypted secret material was not persisted")
	}
	if got.EABKid != cert.EABKid {
		t.Fatalf("managed certificate EAB KID = %q, want %q", got.EABKid, cert.EABKid)
	}
	items, err := store.ListManagedCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != cert.ID {
		t.Fatalf("unexpected managed certificates: %#v", items)
	}
}

func TestCustomACMEProviderCRUD(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "custom-acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	provider := domain.CustomACMEProvider{
		ID: "corp-ca", Name: "Corporate CA", DirectoryURL: "https://acme.example.test/directory",
		EABRequired: true, CreatedAt: now, UpdatedAt: now,
	}
	if err = store.SaveCustomACMEProvider(provider); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListCustomACMEProviders()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != provider.ID || items[0].Name != provider.Name ||
		items[0].DirectoryURL != provider.DirectoryURL || !items[0].EABRequired {
		t.Fatalf("unexpected custom ACME provider: %#v", items)
	}

	provider.Name = "Updated Corporate CA"
	provider.UpdatedAt = now.Add(time.Minute)
	if err = store.SaveCustomACMEProvider(provider); err != nil {
		t.Fatal(err)
	}
	items, err = store.ListCustomACMEProviders()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Name != provider.Name {
		t.Fatalf("custom ACME provider update failed: %#v", items)
	}
	deleted, err := store.DeleteCustomACMEProvider(provider.ID)
	if err != nil || !deleted {
		t.Fatalf("delete custom ACME provider: deleted=%v err=%v", deleted, err)
	}
	items, err = store.ListCustomACMEProviders()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("custom ACME provider was not deleted: %#v", items)
	}
}
