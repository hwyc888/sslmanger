//go:build linux && nginx_sudoers_integration

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeployNginxThroughRestrictedSudoers(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("this integration test must run as the unprivileged sslguard user")
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		t.Fatal("sudo is required for the restricted-command integration test:", err)
	}
	if output, err := exec.Command("sudo", "-n", "/usr/bin/systemctl", "status", "nginx").CombinedOutput(); err == nil {
		t.Fatalf("sudoers unexpectedly permits an unlisted systemctl command: %s", output)
	}

	const hostname = "sslguard.example.test"
	const port = 18444
	bundle, caPEM := newTrustedNginxBundle(t, hostname)
	caPath := filepath.Join(t.TempDir(), "sslguard-integration-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0644); err != nil {
		t.Fatal(err)
	}
	oldCAPath, hadOldCA := os.LookupEnv("SSL_CERT_FILE")
	if err := os.Setenv("SSL_CERT_FILE", caPath); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if hadOldCA {
			_ = os.Setenv("SSL_CERT_FILE", oldCAPath)
		} else {
			_ = os.Unsetenv("SSL_CERT_FILE")
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	payload := nginxDeployPayload{
		CertificateID: "sudoers-integration-cert",
		ServerName: hostname,
		VerifyAddress: "127.0.0.1",
		VerifyPort: port,
	}
	raw, err := deployNginx(ctx, payload, bundle)
	if err != nil {
		t.Fatal("deployment through the installed sudoers allowlist failed:", err)
	}
	var result nginxDeploymentResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if !result.TLSVerified || result.NginxConfigTest != "passed" || result.NginxReload != "success" {
		t.Fatalf("unexpected deployment result: %#v", result)
	}

	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		backupPath := filepath.Join(result.BackupDir, name)
		if _, err := os.Stat(backupPath); err != nil {
			t.Fatalf("expected protected backup %s: %v", backupPath, err)
		}
		info, err := os.Stat(backupPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("backup %s mode=%v, want 0600", name, info.Mode().Perm())
		}
	}

	// A different, untrusted issuer passes nginx -t but must fail live TLS
	// verification. The real sudoers/systemd reload path must restore the
	// previous certificate and key, then reload the working configuration.
	untrustedBundle, _ := newTrustedNginxBundle(t, hostname)
	if _, err := deployNginx(ctx, payload, untrustedBundle); err == nil {
		t.Fatal("expected TLS trust verification to reject the untrusted replacement certificate")
	}
	certificatePath := filepath.Join(defaultNginxCertificateDir, hostname, "fullchain.pem")
	privateKeyPath := filepath.Join(defaultNginxCertificateDir, hostname, "privkey.pem")
	deployedCertificate, err := os.ReadFile(certificatePath)
	if err != nil || string(deployedCertificate) != bundle.CertificatePEM {
		t.Fatalf("rollback did not restore the trusted fullchain: err=%v", err)
	}
	deployedKey, err := os.ReadFile(privateKeyPath)
	if err != nil || string(deployedKey) != bundle.PrivateKeyPEM {
		t.Fatalf("rollback did not restore the private key: err=%v", err)
	}
	if err := verifyNginxTLS(ctx, "127.0.0.1", hostname, port, bundle.FingerprintSHA256); err != nil {
		t.Fatalf("Nginx is not serving the restored trusted certificate: %v", err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to load test CA")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: hostname},
	}}
	response, err := client.Get("https://127.0.0.1:" + fmt.Sprint(port) + "/")
	if err != nil {
		t.Fatal("HTTPS request to Nginx after rollback failed:", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("Nginx status=%d, want 200", response.StatusCode)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "sslguard-sudoers-ok") {
		t.Fatalf("unexpected Nginx response body: %q", body)
	}
}

func newTrustedNginxBundle(t *testing.T, hostname string) (certificateBundle, []byte) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: caSerial,
		Subject: pkix.Name{CommonName: "SSLGuard Nginx Integration CA"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(48 * time.Hour),
		IsCA: true,
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: leafSerial,
		Subject: pkix.Name{CommonName: hostname},
		DNSNames: []string{hostname},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCertificate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	fingerprint := sha256.Sum256(leafDER)
	return certificateBundle{
		CertificatePEM: string(append(leafPEM, caPEM...)),
		PrivateKeyPEM: string(keyPEM),
		FingerprintSHA256: strings.ToUpper(hex.EncodeToString(fingerprint[:])),
	}, caPEM
}

var _ = errors.Is
