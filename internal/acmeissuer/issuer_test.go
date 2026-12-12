package acmeissuer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeDomains(t *testing.T) {
	got, err := normalizeDomains([]string{"Example.com", "*.example.com", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "*.example.com" || got[1] != "example.com" {
		t.Fatalf("unexpected normalized domains: %#v", got)
	}
}

func TestNormalizeDomainsRejectsInvalid(t *testing.T) {
	if _, err := normalizeDomains([]string{"https://example.com"}); err == nil {
		t.Fatal("expected invalid domain to be rejected")
	}
}

func TestAccountKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	user, err := loadAccount(dir, "ops@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if user.key == nil {
		t.Fatal("expected generated ACME account key")
	}
	if err = saveAccount(dir, user); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "account.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("account key permissions = %o, want 600", info.Mode().Perm())
	}
	loaded, err := loadAccount(dir, "ops@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.key == nil || loaded.key.PublicKey.X.Cmp(user.key.PublicKey.X) != 0 || loaded.key.PublicKey.Y.Cmp(user.key.PublicKey.Y) != 0 {
		t.Fatal("persisted ACME account key did not round-trip")
	}
}
