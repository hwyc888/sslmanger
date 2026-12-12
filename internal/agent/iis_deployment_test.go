package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func TestDeployIISConvertsCertificateUpdatesBindingAndVerifiesTLS(t *testing.T) {
	bundle, key := newIISTestBundle(t, "www.example.com")
	var deployed iisDeploymentCommand
	verified := false
	ops := iisDeploymentOps{
		deploy: func(_ context.Context, command iisDeploymentCommand) (iisDeploymentSnapshot, error) {
			deployed = command
			privateKey, leaf, _, err := pkcs12.DecodeChain(command.PFX, command.Password)
			if err != nil { t.Fatalf("decode generated PFX: %v", err) }
			if leaf.Subject.CommonName != "www.example.com" { t.Fatalf("PFX leaf=%q", leaf.Subject.CommonName) }
			decodedKey, ok := privateKey.(*ecdsa.PrivateKey)
			if !ok || decodedKey.X.Cmp(key.X) != 0 || decodedKey.Y.Cmp(key.Y) != 0 { t.Fatal("PFX private key does not match source key") }
			return iisDeploymentSnapshot{SiteName: command.SiteName, ServerName: command.ServerName, HTTPSPort: command.HTTPSPort, BindingInformation: "*:443:www.example.com", PreviousCertificateHash: "AABB", PreviousCertificateStore: "WebHosting", PreviousSSLFlags: 0, PreviousHadCertificate: true, Thumbprint: "0123456789ABCDEF"}, nil
		},
		rollback: func(context.Context, iisDeploymentSnapshot) error { t.Fatal("unexpected rollback"); return nil },
		verify: func(_ context.Context, address, name string, port int, fingerprint string) error {
			verified = address == "127.0.0.1" && name == "www.example.com" && port == 443 && fingerprint == bundle.FingerprintSHA256
			if !verified { return errors.New("unexpected TLS verification parameters") }
			return nil
		},
	}
	raw, err := deployIISWithOps(context.Background(), iisDeployPayload{CertificateID: "cert-1", SiteName: "Default Web Site", ServerName: "WWW.Example.com", HTTPSPort: 443, VerifyAddress: "127.0.0.1", VerifyPort: 443}, bundle, ops)
	if err != nil { t.Fatal(err) }
	if !verified { t.Fatal("IIS TLS verification was not performed") }
	if deployed.SiteName != "Default Web Site" || deployed.ServerName != "www.example.com" || deployed.HTTPSPort != 443 || len(deployed.PFX) == 0 || deployed.Password == "" { t.Fatalf("unexpected deployment command: %#v", deployed) }
	var result iisDeploymentResult
	if err := json.Unmarshal(raw, &result); err != nil { t.Fatal(err) }
	if !result.TLSVerified || result.Thumbprint != "0123456789ABCDEF" || result.BindingInformation != "*:443:www.example.com" { t.Fatalf("unexpected IIS deployment result: %#v", result) }
}

func TestDeployIISRollsBackBindingWhenTLSVerificationFails(t *testing.T) {
	bundle, _ := newIISTestBundle(t, "www.example.com")
	rollbackCalled := false
	ops := iisDeploymentOps{
		deploy: func(_ context.Context, command iisDeploymentCommand) (iisDeploymentSnapshot, error) { return iisDeploymentSnapshot{SiteName: command.SiteName, ServerName: command.ServerName, HTTPSPort: command.HTTPSPort, PreviousCertificateHash: "AABB", PreviousCertificateStore: "My", PreviousSSLFlags: 1}, nil },
		rollback: func(_ context.Context, snapshot iisDeploymentSnapshot) error { rollbackCalled = snapshot.PreviousCertificateHash == "AABB" && snapshot.PreviousCertificateStore == "My" && snapshot.PreviousSSLFlags == 1; return nil },
		verify: func(context.Context, string, string, int, string) error { return errors.New("served old certificate") },
	}
	_, err := deployIISWithOps(context.Background(), iisDeployPayload{SiteName: "Default Web Site", ServerName: "www.example.com"}, bundle, ops)
	if err == nil || !strings.Contains(err.Error(), "previous certificate binding restored") || !rollbackCalled { t.Fatalf("expected failed verification and successful rollback, err=%v rollback=%v", err, rollbackCalled) }
}

func TestDeployIISRejectsInvalidTargetAndCertificateBeforeMutation(t *testing.T) {
	bundle, _ := newIISTestBundle(t, "www.example.com")
	deployCalls := 0
	ops := iisDeploymentOps{
		deploy: func(context.Context, iisDeploymentCommand) (iisDeploymentSnapshot, error) { deployCalls++; return iisDeploymentSnapshot{}, nil },
		rollback: func(context.Context, iisDeploymentSnapshot) error { return nil },
		verify: func(context.Context, string, string, int, string) error { return nil },
	}
	for _, payload := range []iisDeployPayload{{SiteName: "", ServerName: "www.example.com"}, {SiteName: strings.Repeat("a", 129), ServerName: "www.example.com"}, {SiteName: "Default Web Site", ServerName: "*.example.com"}, {SiteName: "Default Web Site", ServerName: "www.example.com", HTTPSPort: 70000}} {
		if _, err := deployIISWithOps(context.Background(), payload, bundle, ops); err == nil { t.Errorf("expected invalid payload to fail: %#v", payload) }
	}
	badFingerprint := bundle
	badFingerprint.FingerprintSHA256 = strings.Repeat("0", 64)
	if _, err := deployIISWithOps(context.Background(), iisDeployPayload{SiteName: "Default Web Site", ServerName: "www.example.com"}, badFingerprint, ops); err == nil { t.Fatal("expected fingerprint mismatch to fail") }
	if deployCalls != 0 { t.Fatalf("invalid deployment reached Windows mutation layer %d times", deployCalls) }
}

func newIISTestBundle(t *testing.T, hostname string) (certificateBundle, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(991), Subject: pkix.Name{CommonName: hostname}, DNSNames: []string{hostname}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24*time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil { t.Fatal(err) }
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil { t.Fatal(err) }
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	sum := sha256.Sum256(der)
	return certificateBundle{CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM), FingerprintSHA256: strings.ToUpper(hex.EncodeToString(sum[:]))}, key
}
