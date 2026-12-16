package security

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureServerCertificateRefreshesMissingSANsWithoutRotatingKey(t *testing.T) {
	dataDir := t.TempDir()
	ca, err := EnsureAuthority(dataDir)
	if err != nil {
		t.Fatal(err)
	}

	certPath, keyPath, err := EnsureServerCertificate(dataDir, ca, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	originalKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	originalCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}

	updatedCertPath, updatedKeyPath, err := EnsureServerCertificate(dataDir, ca, []string{"localhost", "127.0.0.1", "192.168.22.249"})
	if err != nil {
		t.Fatal(err)
	}
	if updatedCertPath != certPath || updatedKeyPath != keyPath {
		t.Fatalf("certificate paths changed: %q, %q", updatedCertPath, updatedKeyPath)
	}
	updatedKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(originalKey, updatedKey) {
		t.Fatal("refreshing server SANs unexpectedly rotated the private key")
	}
	updatedCertPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(originalCert, updatedCertPEM) {
		t.Fatal("server certificate was not refreshed for the new LAN IP SAN")
	}
	block, _ := pem.Decode(updatedCertPEM)
	if block == nil {
		t.Fatal("updated server certificate is not valid PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.CheckSignatureFrom(ca.Certificate); err != nil {
		t.Fatal("updated server certificate is not signed by the existing Agent CA")
	}
	found := false
	for _, ip := range cert.IPAddresses {
		if ip.String() == "192.168.22.249" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("updated certificate SANs do not include the LAN IP: %#v", cert.IPAddresses)
	}
}

func TestEnsureServerCertificateReusesMatchingSANs(t *testing.T) {
	dataDir := t.TempDir()
	ca, err := EnsureAuthority(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, err := EnsureServerCertificate(dataDir, ca, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	originalCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	originalKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := EnsureServerCertificate(dataDir, ca, []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	currentCert, err := os.ReadFile(filepath.Clean(certPath))
	if err != nil {
		t.Fatal(err)
	}
	currentKey, err := os.ReadFile(filepath.Clean(keyPath))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(originalCert, currentCert) || !bytes.Equal(originalKey, currentKey) {
		t.Fatal("matching server certificate and key should be preserved")
	}
}
