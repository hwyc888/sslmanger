//go:build linux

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
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnsureDirectoryUsesGroupWritableSetgidMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificates")
	if err := ensureDirectory(path, nginxDirectoryMode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0770 || info.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("directory mode=%v, want group-writable 2770 with setgid", info.Mode())
	}
}

func TestDeployNginxWritesCertificateTestsReloadsAndVerifies(t *testing.T) {
	bundle := newNginxBundle(t, "example.com")
	root := t.TempDir()
	certificateDir := filepath.Join(root, "certs")
	backupDir := filepath.Join(root, "backups")
	var commands []string
	verified := false
	ops := nginxDeploymentOps{
		certificateDir: certificateDir,
		backupDir: backupDir,
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			commands = append(commands, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		verify: func(_ context.Context, address, serverName string, port int, fingerprint string) error {
			verified = address == "127.0.0.1" && serverName == "example.com" && port == 443 && fingerprint == bundle.FingerprintSHA256
			if !verified {
				return errors.New("unexpected TLS verification parameters")
			}
			return nil
		},
	}

	raw, err := deployNginxWithOps(context.Background(), nginxDeployPayload{
		CertificateID: "cert-1", ServerName: "example.com", VerifyAddress: "127.0.0.1", VerifyPort: 443,
	}, bundle, ops)
	if err != nil {
		t.Fatal(err)
	}
	if !verified {
		t.Fatal("TLS verification was not performed")
	}
	if strings.Join(commands, "|") != "nginx -t|systemctl reload nginx" {
		t.Fatalf("unexpected command sequence: %#v", commands)
	}
	targetDir := filepath.Join(certificateDir, "example.com")
	fullchain, err := os.ReadFile(filepath.Join(targetDir, "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := os.ReadFile(filepath.Join(targetDir, "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(fullchain) != bundle.CertificatePEM || string(privateKey) != bundle.PrivateKeyPEM {
		t.Fatal("deployed certificate files do not match the supplied bundle")
	}
	certInfo, err := os.Stat(filepath.Join(targetDir, "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if certInfo.Mode().Perm() != 0644 {
		t.Fatalf("fullchain.pem mode = %v", certInfo.Mode().Perm())
	}
	keyInfo, err := os.Stat(filepath.Join(targetDir, "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("privkey.pem mode = %v", keyInfo.Mode().Perm())
	}
	var result nginxDeploymentResult
	if err = json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if !result.TLSVerified || result.NginxConfigTest != "passed" || result.NginxReload != "success" || result.ServerName != "example.com" {
		t.Fatalf("unexpected deployment result: %#v", result)
	}
}

func TestDeployNginxRestoresPreviousFilesWhenConfigTestFails(t *testing.T) {
	bundle := newNginxBundle(t, "example.com")
	root := t.TempDir()
	certificateDir := filepath.Join(root, "certs")
	backupDir := filepath.Join(root, "backups")
	targetDir := filepath.Join(certificateDir, "example.com")
	if err := os.MkdirAll(targetDir, 0750); err != nil {
		t.Fatal(err)
	}
	fullchainPath := filepath.Join(targetDir, "fullchain.pem")
	privateKeyPath := filepath.Join(targetDir, "privkey.pem")
	if err := os.WriteFile(fullchainPath, []byte("old certificate"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, []byte("old private key"), 0600); err != nil {
		t.Fatal(err)
	}
	var commands []string
	testCount := 0
	verified := false
	ops := nginxDeploymentOps{
		certificateDir: certificateDir,
		backupDir: backupDir,
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			command := name+" "+strings.Join(args, " ")
			commands = append(commands, command)
			if command == "nginx -t" {
				testCount++
				if testCount == 1 {
					return []byte("invalid certificate path"), errors.New("config test failed")
				}
			}
			return nil, nil
		},
		verify: func(context.Context, string, string, int, string) error {
			verified = true
			return nil
		},
	}

	_, err := deployNginxWithOps(context.Background(), nginxDeployPayload{
		CertificateID: "cert-1", ServerName: "example.com",
	}, bundle, ops)
	if err == nil {
		t.Fatal("expected Nginx config test failure")
	}
	fullchain, readErr := os.ReadFile(fullchainPath)
	if readErr != nil || string(fullchain) != "old certificate" {
		t.Fatalf("old fullchain was not restored: %q, err=%v", fullchain, readErr)
	}
	privateKey, readErr := os.ReadFile(privateKeyPath)
	if readErr != nil || string(privateKey) != "old private key" {
		t.Fatalf("old private key was not restored: %q, err=%v", privateKey, readErr)
	}
	if verified {
		t.Fatal("TLS verification must not run when nginx -t fails")
	}
	if strings.Join(commands, "|") != "nginx -t|nginx -t|systemctl reload nginx" {
		t.Fatalf("unexpected rollback command sequence: %#v", commands)
	}
}

func TestDeployNginxRestoresPreviousFilesWhenTLSVerificationFails(t *testing.T) {
	bundle := newNginxBundle(t, "example.com")
	root := t.TempDir()
	certificateDir := filepath.Join(root, "certs")
	backupDir := filepath.Join(root, "backups")
	targetDir := filepath.Join(certificateDir, "example.com")
	if err := os.MkdirAll(targetDir, 0750); err != nil {
		t.Fatal(err)
	}
	fullchainPath := filepath.Join(targetDir, "fullchain.pem")
	privateKeyPath := filepath.Join(targetDir, "privkey.pem")
	if err := os.WriteFile(fullchainPath, []byte("old certificate"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, []byte("old private key"), 0600); err != nil {
		t.Fatal(err)
	}
	var commands []string
	ops := nginxDeploymentOps{
		certificateDir: certificateDir,
		backupDir: backupDir,
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			commands = append(commands, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		verify: func(context.Context, string, string, int, string) error {
			return errors.New("served certificate fingerprint mismatch")
		},
	}

	_, err := deployNginxWithOps(context.Background(), nginxDeployPayload{
		CertificateID: "cert-1", ServerName: "example.com",
	}, bundle, ops)
	if err == nil {
		t.Fatal("expected TLS verification failure")
	}
	fullchain, readErr := os.ReadFile(fullchainPath)
	if readErr != nil || string(fullchain) != "old certificate" {
		t.Fatalf("old fullchain was not restored: %q, err=%v", fullchain, readErr)
	}
	privateKey, readErr := os.ReadFile(privateKeyPath)
	if readErr != nil || string(privateKey) != "old private key" {
		t.Fatalf("old private key was not restored: %q, err=%v", privateKey, readErr)
	}
	if strings.Join(commands, "|") != "nginx -t|systemctl reload nginx|nginx -t|systemctl reload nginx" {
		t.Fatalf("unexpected rollback command sequence: %#v", commands)
	}
}

func TestDeployNginxRejectsSymlinkTargetAndFingerprintMismatch(t *testing.T) {
	bundle := newNginxBundle(t, "example.com")
	root := t.TempDir()
	certificateDir := filepath.Join(root, "certs")
	backupDir := filepath.Join(root, "backups")
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(certificateDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(certificateDir, "example.com")); err != nil {
		t.Fatal(err)
	}
	ops := nginxDeploymentOps{
		certificateDir: certificateDir,
		backupDir: backupDir,
		run: func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		verify: func(context.Context, string, string, int, string) error { return nil },
	}
	if _, err := deployNginxWithOps(context.Background(), nginxDeployPayload{CertificateID: "cert-1", ServerName: "example.com"}, bundle, ops); err == nil {
		t.Fatal("symlink target directory must be rejected")
	}

	bundle.FingerprintSHA256 = strings.Repeat("0", 64)
	ops.certificateDir = filepath.Join(root, "other-certs")
	if _, err := deployNginxWithOps(context.Background(), nginxDeployPayload{CertificateID: "cert-1", ServerName: "example.com"}, bundle, ops); err == nil {
		t.Fatal("certificate fingerprint mismatch must be rejected")
	}
}

func TestDeployNginxRequiresCommandRunner(t *testing.T) {
	bundle := newNginxBundle(t, "example.com")
	ops := nginxDeploymentOps{
		certificateDir: t.TempDir(),
		backupDir: t.TempDir(),
		verify: func(context.Context, string, string, int, string) error { return nil },
	}
	if _, err := deployNginxWithOps(context.Background(), nginxDeployPayload{CertificateID: "cert-1", ServerName: "example.com"}, bundle, ops); err == nil {
		t.Fatal("deployment must fail closed without a command runner")
	}
}

func newNginxBundle(t *testing.T, hostname string) certificateBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject: pkix.Name{CommonName: hostname},
		DNSNames: []string{hostname},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24*time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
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
	sum := sha256.Sum256(der)
	return certificateBundle{
		CertificatePEM: string(certPEM),
		PrivateKeyPEM: string(keyPEM),
		FingerprintSHA256: strings.ToUpper(hex.EncodeToString(sum[:])),
	}
}
