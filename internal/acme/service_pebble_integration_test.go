//go:build pebble_integration

package acme

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestIssueAndRenewAgainstPebble(t *testing.T) {
	runPebbleIssueAndRenew(t, "", "")
}

func TestIssueAndRenewWithEABAgainstPebble(t *testing.T) {
	kid := os.Getenv("SSLGUARD_TEST_ACME_EAB_KID")
	hmac := os.Getenv("SSLGUARD_TEST_ACME_EAB_HMAC")
	if kid == "" || hmac == "" {
		t.Fatal("SSLGUARD_TEST_ACME_EAB_KID and SSLGUARD_TEST_ACME_EAB_HMAC are required")
	}
	runPebbleIssueAndRenew(t, kid, hmac)
}

func runPebbleIssueAndRenew(t *testing.T, eabKid, eabHMAC string) {
	t.Helper()
	directoryURL := os.Getenv("SSLGUARD_TEST_ACME_DIRECTORY_URL")
	if directoryURL == "" {
		t.Fatal("SSLGUARD_TEST_ACME_DIRECTORY_URL must point to the local Pebble ACME directory")
	}

	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	service := New(store, vault, 5002)
	service.directoryURLOverride = directoryURL

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const domainName = "sslguard-pebble.example.test"
	const email = "acme-pebble@example.test"
	issued, err := service.Issue(ctx, IssueRequest{
		Domains: []string{domainName},
		Email: email,
		CA: "letsencrypt-staging",
		Challenge: "http-01",
		EABKid: eabKid,
		EABHMAC: eabHMAC,
	})
	if err != nil {
		t.Fatal("issue certificate through Pebble HTTP-01:", err)
	}
	if issued.CA != "letsencrypt-staging" || issued.Challenge != "http-01" || issued.Status != "active" {
		t.Fatalf("unexpected issued certificate metadata: %#v", issued)
	}
	if len(issued.PrivateKeyEncrypted) == 0 || len(issued.CertificatePEM) == 0 {
		t.Fatal("issued certificate or encrypted private key was not persisted")
	}
	account, err := store.GetACMEAccount(directoryURL, email)
	if err != nil {
		t.Fatal("persist ACME account registration:", err)
	}
	if len(account.PrivateKeyEncrypted) == 0 || len(account.RegistrationJSON) == 0 {
		t.Fatal("ACME account private key or registration was not persisted")
	}
	bundle, err := service.GetBundle(issued.ID)
	if err != nil {
		t.Fatal("decrypt issued certificate bundle:", err)
	}
	leaf, err := certcrypto.ParsePEMCertificate(bundle.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateDomains(leaf, []string{domainName}); err != nil {
		t.Fatal("issued certificate does not cover the requested domain:", err)
	}
	if err := validateKeyPair(leaf, bundle.PrivateKeyPEM); err != nil {
		t.Fatal("issued certificate private key does not match:", err)
	}

	renewed, err := service.Renew(ctx, issued.ID)
	if err != nil {
		t.Fatal("renew certificate through Pebble HTTP-01:", err)
	}
	if renewed.ID != issued.ID {
		t.Fatalf("renewal changed managed certificate ID: before=%s after=%s", issued.ID, renewed.ID)
	}
	if renewed.FingerprintSHA256 == issued.FingerprintSHA256 {
		t.Fatal("Pebble renewal did not replace the issued certificate")
	}
	if renewed.LastIssuedAt.Before(issued.LastIssuedAt) {
		t.Fatalf("renewal timestamp moved backwards: before=%s after=%s", issued.LastIssuedAt, renewed.LastIssuedAt)
	}

	versions, err := store.ListManagedCertificateVersions(issued.ID)
	if err != nil {
		t.Fatal("list certificate version history:", err)
	}
	if len(versions) != 1 || versions[0].FingerprintSHA256 != issued.FingerprintSHA256 {
		t.Fatalf("renewal did not preserve the previous certificate version: %#v", versions)
	}
	if _, err := service.GetBundle(renewed.ID); err != nil {
		t.Fatal("decrypt renewed certificate bundle:", err)
	}
}
