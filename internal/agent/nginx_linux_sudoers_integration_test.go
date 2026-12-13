//go:build linux && nginx_sudoers_integration

package agent

import (
	"context"
	"crypto"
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
	"fmt"
	"io"
	"math/big"
	"net"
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
	leafBlock, _ := pem.Decode([]byte(bundle.CertificatePEM))
	if leafBlock == nil {
		t.Fatal("generated leaf certificate PEM is invalid")
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: hostname, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("generated leaf certificate is not valid under Go's system roots: issuer=%s subject=%s: %v", leaf.Issuer, leaf.Subject, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	payload := nginxDeployPayload{
		CertificateID: "sudoers-integration-cert",
		ServerName: hostname,
		VerifyAddress: "127.0.0.1",
		VerifyPort: port,
	}
	ops := nginxDeploymentOps{
		certificateDir: defaultNginxCertificateDir,
		backupDir: defaultNginxBackupDir,
		run: runNginxCommand,
		verify: func(verifyCtx context.Context, address, serverName string, verifyPort int, expectedFingerprint string) error {
			verifyErr := verifyNginxTLS(verifyCtx, address, serverName, verifyPort, expectedFingerprint)
			if verifyErr == nil {
				return nil
			}
			dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{ServerName: serverName, InsecureSkipVerify: true}}
			conn, dialErr := dialer.DialContext(verifyCtx, "tcp", net.JoinHostPort(address, fmt.Sprint(verifyPort)))
			if dialErr != nil {
				return fmt.Errorf("%w; diagnostic TLS dial failed: %v", verifyErr, dialErr)
			}
			defer conn.Close()
			state := conn.(*tls.Conn).ConnectionState()
			if len(state.PeerCertificates) == 0 {
				return fmt.Errorf("%w; Nginx presented no peer certificate", verifyErr)
			}
			peer := state.PeerCertificates[0]
			fingerprint := sha256.Sum256(peer.Raw)
			return fmt.Errorf("%w; served peer=%s sha256=%s chain=%d", verifyErr, peer.Subject, strings.ToUpper(hex.EncodeToString(fingerprint[:])), len(state.PeerCertificates))
		},
	}
	raw, err := deployNginxWithOps(ctx, payload, bundle, ops)
	if err != nil {
		dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{ServerName: hostname, InsecureSkipVerify: true}}
		conn, dialErr := dialer.DialContext(ctx, "tcp", "127.0.0.1:18444")
		if dialErr != nil {
			t.Fatalf("deployment failed: %v; diagnostic TLS dial failed: %v", err, dialErr)
		}
		state := conn.(*tls.Conn).ConnectionState()
		var peer string
		if len(state.PeerCertificates) > 0 {
			peer = state.PeerCertificates[0].Subject.String()
			fingerprint := sha256.Sum256(state.PeerCertificates[0].Raw)
			peer += " sha256=" + strings.ToUpper(hex.EncodeToString(fingerprint[:]))
		}
		_ = conn.Close()
		roots, rootErr := x509.SystemCertPool()
		if rootErr != nil {
			t.Fatalf("deployment failed: %v; system root pool failed: %v; served peer: %s", err, rootErr, peer)
		}
		t.Fatalf("deployment through the installed sudoers allowlist failed: %v; served peer: %s; peer chain count: %d; system root pool: %t", err, peer, len(state.PeerCertificates), roots != nil)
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
	untrustedBundle, _ := newUntrustedNginxBundle(t, hostname)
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

	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to load test CA")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: clientRoots, ServerName: hostname},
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
	caPath := os.Getenv("SSLGUARD_TEST_CA_CERT")
	keyPath := os.Getenv("SSLGUARD_TEST_CA_KEY")
	if caPath == "" || keyPath == "" {
		t.Fatal("SSLGUARD_TEST_CA_CERT and SSLGUARD_TEST_CA_KEY must be set by the integration harness")
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		t.Fatal("integration CA certificate PEM is invalid")
	}
	caCertificate, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal("load Go system trust roots:", err)
	}
	if _, err := caCertificate.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("test CA is not trusted by the Go system root pool: %v", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		t.Fatal("integration CA private key PEM is invalid")
	}
	var parsedKey any
	parsedKey, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		parsedKey, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	}
	if err != nil {
		t.Fatal(err)
	}
	caKey, ok := parsedKey.(crypto.Signer)
	if !ok {
		t.Fatal("integration CA private key does not implement crypto.Signer")
	}
	return newNginxBundleSignedBy(t, hostname, caCertificate, caKey, caPEM), caPEM
}

func newUntrustedNginxBundle(t *testing.T, hostname string) (certificateBundle, []byte) {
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
		SerialNumber: caSerial.Add(caSerial, big.NewInt(1)),
		Subject: pkix.Name{CommonName: "Untrusted SSLGuard Integration CA"},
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
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return newNginxBundleSignedBy(t, hostname, caCertificate, caKey, caPEM), caPEM
}

func newNginxBundleSignedBy(t *testing.T, hostname string, caCertificate *x509.Certificate, caKey crypto.Signer, caPEM []byte) certificateBundle {
	t.Helper()
	now := time.Now().UTC()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: leafSerial.Add(leafSerial, big.NewInt(1)),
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
	}
}
