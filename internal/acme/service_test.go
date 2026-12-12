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
