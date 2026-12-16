package security

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
)

func TestEnsureServerCertificateRefreshesMissingSANs(t *testing.T) {
	dataDir := t.TempDir()
	ca, err := EnsureAuthority(dataDir)
	if err != nil {
		t.Fatalf("EnsureAuthority error=%v", err)
	}

	certPath, _, err := EnsureServerCertificate(dataDir, ca, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatalf("initial EnsureServerCertificate error=%v", err)
	}
	firstPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}

	certPath, _, err = EnsureServerCertificate(dataDir, ca, []string{"localhost", "127.0.0.1", "192.0.2.10"})
	if err != nil {
		t.Fatalf("SAN refresh EnsureServerCertificate error=%v", err)
	}
	secondPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(firstPEM, secondPEM) {
		t.Fatal("server certificate was not refreshed after adding a required SAN")
	}

	block, _ := pem.Decode(secondPEM)
	if block == nil {
		t.Fatal("refreshed server certificate is not PEM encoded")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.VerifyHostname("192.0.2.10"); err != nil {
		t.Fatalf("refreshed certificate does not cover new IP SAN: %v", err)
	}
	if err := cert.CheckSignatureFrom(ca.Certificate); err != nil {
		t.Fatalf("refreshed certificate is not signed by the existing Agent CA: %v", err)
	}

	beforeStableCall := append([]byte(nil), secondPEM...)
	_, _, err = EnsureServerCertificate(dataDir, ca, []string{"localhost", "127.0.0.1", "192.0.2.10"})
	if err != nil {
		t.Fatalf("stable EnsureServerCertificate error=%v", err)
	}
	afterStableCall, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeStableCall, afterStableCall) {
		t.Fatal("server certificate changed even though all requested SANs were already present")
	}
}
