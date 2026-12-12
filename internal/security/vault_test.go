package security

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestVaultEncryptDecryptAndPurposeBinding(t *testing.T) {
	vault, err := NewVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("cloudflare-secret")
	ciphertext, err := vault.Encrypt("dns:cloudflare:example.com", plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, plain) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := vault.Decrypt("dns:cloudflare:example.com", ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted value = %q, want %q", got, plain)
	}
	if _, err = vault.Decrypt("dns:other:example.com", ciphertext); err == nil {
		t.Fatal("decrypt with a different purpose must fail")
	}
}

func TestVaultPersistsKeyAcrossInstances(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	first, err := NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := first.Encrypt("account", []byte("account-key"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := second.Decrypt("account", ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "account-key" {
		t.Fatalf("unexpected decrypted value %q", plain)
	}
}
