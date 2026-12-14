package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
	"software.sslmate.com/src/go-pkcs12"
)

func TestNormalizeDomains(t *testing.T) {
	got, err := normalizeDomains([]string{"WWW.Example.com", "example.com", "*.example.com", "www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "*.example.com" || got[1] != "example.com" || got[2] != "www.example.com" {
		t.Fatalf("unexpected normalized domains: %#v", got)
	}
	for _, invalid := range [][]string{{"https://example.com"}, {"*.com"}, {"bad domain.example"}, {""}} {
		if _, err := normalizeDomains(invalid); err == nil {
			t.Fatalf("normalizeDomains(%q) should fail", invalid)
		}
	}
}

func TestImportStoresEncryptedKeyAndReturnsBundle(t *testing.T) {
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
	service := New(store, vault, 80)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com", "www.example.com"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	managed, err := service.Import(t.Context(), ImportRequest{
		Domains: []string{"example.com", "www.example.com"}, CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	if managed.CA != "manual" || managed.Status != "active" {
		t.Fatalf("unexpected imported certificate: %#v", managed)
	}
	bundle, err := service.GetBundle(managed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(bundle.PrivateKeyPEM) != string(keyPEM) || string(bundle.CertificatePEM) != string(certPEM) {
		t.Fatal("downloaded bundle did not match imported certificate material")
	}
}

func TestIssueRejectsWildcardWithoutDNS01BeforeNetwork(t *testing.T) {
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
	service := New(store, vault, 80)
	_, err = service.Issue(t.Context(), IssueRequest{
		Domains: []string{"*.example.com"}, Email: "admin@example.com", CA: "letsencrypt", Challenge: "http-01",
	})
	if err == nil || err.Error() != "wildcard certificates require DNS-01 validation" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestIssueRejectsUnknownCAWithoutNetwork(t *testing.T) {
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
	service := New(store, vault, 80)
	_, err = service.Issue(t.Context(), IssueRequest{
		Domains: []string{"example.com"}, Email: "admin@example.com", CA: "not-a-real-ca", Challenge: "http-01",
	})
	if err == nil {
		t.Fatal("unknown CA must be rejected")
	}
}

func TestImportPFX(t *testing.T) {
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
	service := New(store, vault, 80)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(84), Subject: pkix.Name{CommonName: "pfx.example.com"},
		DNSNames: []string{"pfx.example.com"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pfxData, err := pkcs12.Modern2023.Encode(key, leaf, nil, "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	managed, err := service.Import(t.Context(), ImportRequest{
		Domains: []string{"pfx.example.com"}, PFXBase64: base64.StdEncoding.EncodeToString(pfxData), PFXPassword: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	if managed.CA != "manual" || managed.Domains[0] != "pfx.example.com" {
		t.Fatalf("unexpected imported PFX metadata: %#v", managed)
	}
	if _, err = service.GetBundle(managed.ID); err != nil {
		t.Fatal(err)
	}
	_, err = service.Import(t.Context(), ImportRequest{
		Domains: []string{"pfx.example.com"}, PFXBase64: base64.StdEncoding.EncodeToString(pfxData), PFXPassword: "wrong-password",
	})
	if err == nil {
		t.Fatal("PFX with wrong password must be rejected")
	}
}

func TestShouldVerifyIssuedChain(t *testing.T) {
	if shouldVerifyIssuedChain("letsencrypt-staging") {
		t.Fatal("Let's Encrypt staging chain should not be required to validate against public roots")
	}
	if shouldVerifyIssuedChain("googletrust-staging") {
		t.Fatal("Google Trust staging chain should not be required to validate against public roots")
	}
	if !shouldVerifyIssuedChain("letsencrypt") {
		t.Fatal("production certificate chains must be verified")
	}
}


func TestImportReplacementKeepsAssetIDAndCreatesVersionHistory(t *testing.T) {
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
	service := New(store, vault, 80)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	makeCertificate := func(serial int64, notAfter time.Time) []byte {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject: pkix.Name{CommonName: "replace.example.com"},
			DNSNames: []string{"replace.example.com"},
			NotBefore: now.Add(-time.Hour),
			NotAfter: notAfter,
			KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		der, createErr := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if createErr != nil {
			t.Fatal(createErr)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	firstPEM := makeCertificate(101, now.Add(24*time.Hour))
	first, err := service.Import(t.Context(), ImportRequest{
		Domains: []string{"replace.example.com"},
		CertificatePEM: string(firstPEM),
		PrivateKeyPEM: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}

	secondPEM := makeCertificate(102, now.Add(48*time.Hour))
	second, err := service.Import(t.Context(), ImportRequest{
		Domains: []string{"replace.example.com"},
		ReplaceID: first.ID,
		CertificatePEM: string(secondPEM),
		PrivateKeyPEM: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID {
		t.Fatalf("replacement must preserve the managed certificate ID: first=%s second=%s", first.ID, second.ID)
	}
	if second.FingerprintSHA256 == first.FingerprintSHA256 {
		t.Fatal("replacement should update the active certificate fingerprint")
	}

	versions, err := store.ListManagedCertificateVersions(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 || versions[0].Version != 1 || versions[0].FingerprintSHA256 != first.FingerprintSHA256 {
		t.Fatalf("unexpected certificate version history: %#v", versions)
	}
	if versions[0].NotAfter != first.NotAfter {
		t.Fatalf("historical validity date changed: got %s want %s", versions[0].NotAfter, first.NotAfter)
	}

	bundle, err := service.GetBundle(second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(bundle.CertificatePEM) != string(secondPEM) || string(bundle.PrivateKeyPEM) != string(keyPEM) {
		t.Fatal("current managed bundle does not contain the replacement certificate")
	}

	_, err = service.Import(t.Context(), ImportRequest{
		Domains: []string{"other.example.com"},
		ReplaceID: first.ID,
		CertificatePEM: string(secondPEM),
		PrivateKeyPEM: string(keyPEM),
	})
	if err == nil {
		t.Fatal("replacement with a different domain set must be rejected")
	}
	versions, err = store.ListManagedCertificateVersions(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 {
		t.Fatalf("rejected replacement must not create a history version: %#v", versions)
	}
}

func TestIssueRejectsUnsafeCustomDirectoryBeforeNetwork(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "custom-directory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	service := New(store, vault, 80)
	_, err = service.Issue(t.Context(), IssueRequest{
		Domains: []string{"example.com"}, Email: "admin@example.com",
		CA: "custom", DirectoryURL: "http://127.0.0.1:8080/directory",
	})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("unsafe custom directory should be rejected before network access, got: %v", err)
	}
}
