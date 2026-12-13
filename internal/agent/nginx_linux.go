//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

const (
	defaultNginxCertificateDir = "/etc/sslguard/certs"
	defaultNginxBackupDir      = "/etc/sslguard/backups"
	nginxDirectoryMode        = os.FileMode(0770) | os.ModeSetgid
)

type nginxDeploymentOps struct {
	certificateDir string
	backupDir      string
		run            func(context.Context, string, ...string) ([]byte, error)
	verify         func(context.Context, string, string, int, string) error
}

type nginxDeploymentResult struct {
	ServerName                 string    `json:"serverName"`
	CertificateFingerprintSHA256 string  `json:"certificateFingerprintSha256"`
	NotAfter                   time.Time `json:"notAfter"`
	NginxConfigTest            string    `json:"nginxConfigTest"`
	NginxReload                string    `json:"nginxReload"`
	TLSVerified                bool      `json:"tlsVerified"`
	VerifyAddress              string    `json:"verifyAddress"`
	VerifyPort                 int       `json:"verifyPort"`
	BackupDir                  string    `json:"backupDir"`
}

type nginxFileSnapshot struct {
	path    string
	data    []byte
	mode    os.FileMode
	existed bool
}

func deployNginx(ctx context.Context, payload nginxDeployPayload, bundle certificateBundle) (json.RawMessage, error) {
	ops := nginxDeploymentOps{
		certificateDir: defaultNginxCertificateDir,
		backupDir:      defaultNginxBackupDir,
		run:            runNginxCommand,
		verify:         verifyNginxTLS,
	}
	return deployNginxWithOps(ctx, payload, bundle, ops)
}

func deployNginxWithOps(ctx context.Context, payload nginxDeployPayload, bundle certificateBundle, ops nginxDeploymentOps) (json.RawMessage, error) {
	if ops.run == nil || ops.verify == nil {
		return nil, errors.New("Nginx deployment runtime is incomplete")
	}
	if ops.certificateDir == "" || ops.backupDir == "" {
		return nil, errors.New("Nginx certificate and backup directories are required")
	}

	serverName, verifyAddress, verifyPort, leaf, fingerprint, err := validateNginxDeployment(payload, bundle)
	if err != nil {
		return nil, err
	}
	if err = ensureDirectory(ops.certificateDir, nginxDirectoryMode); err != nil {
		return nil, fmt.Errorf("prepare Nginx certificate directory: %w", err)
	}
	if err = ensureDirectory(ops.backupDir, nginxDirectoryMode); err != nil {
		return nil, fmt.Errorf("prepare Nginx backup directory: %w", err)
	}

	targetDir := filepath.Join(ops.certificateDir, serverName)
	if err = ensureDirectory(targetDir, nginxDirectoryMode); err != nil {
		return nil, fmt.Errorf("prepare certificate target directory: %w", err)
	}
	fullchainPath := filepath.Join(targetDir, "fullchain.pem")
	privateKeyPath := filepath.Join(targetDir, "privkey.pem")
	if err = ensureRegularOrMissing(fullchainPath); err != nil {
		return nil, err
	}
	if err = ensureRegularOrMissing(privateKeyPath); err != nil {
		return nil, err
	}

	backupHostDir := filepath.Join(ops.backupDir, serverName)
	if err = ensureDirectory(backupHostDir, nginxDirectoryMode); err != nil {
		return nil, fmt.Errorf("prepare certificate backup directory: %w", err)
	}
	backupDir, err := os.MkdirTemp(backupHostDir, "deploy-")
	if err != nil {
		return nil, fmt.Errorf("create certificate backup: %w", err)
	}
	if err = os.Chmod(backupDir, 0700); err != nil {
		return nil, err
	}

	fullchainSnapshot, err := snapshotNginxFile(fullchainPath, backupDir)
	if err != nil {
		return nil, err
	}
	privateKeySnapshot, err := snapshotNginxFile(privateKeyPath, backupDir)
	if err != nil {
		return nil, err
	}

	if err = atomicWriteNginxFile(fullchainPath, []byte(bundle.CertificatePEM), 0644); err != nil {
		return nil, fmt.Errorf("write fullchain.pem: %w", err)
	}
	if err = atomicWriteNginxFile(privateKeyPath, []byte(bundle.PrivateKeyPEM), 0600); err != nil {
		return nil, rollbackNginxDeployment(err, fullchainSnapshot, privateKeySnapshot, ops)
	}

	if output, testErr := ops.run(ctx, "nginx", "-t"); testErr != nil {
		return nil, rollbackNginxDeployment(commandFailure("nginx -t", output, testErr), fullchainSnapshot, privateKeySnapshot, ops)
	}
	if output, reloadErr := ops.run(ctx, "systemctl", "reload", "nginx"); reloadErr != nil {
		return nil, rollbackNginxDeployment(commandFailure("systemctl reload nginx", output, reloadErr), fullchainSnapshot, privateKeySnapshot, ops)
	}
	if err = ops.verify(ctx, verifyAddress, serverName, verifyPort, fingerprint); err != nil {
		return nil, rollbackNginxDeployment(fmt.Errorf("TLS verification failed: %w", err), fullchainSnapshot, privateKeySnapshot, ops)
	}

	result := nginxDeploymentResult{
		ServerName: serverName,
		CertificateFingerprintSHA256: fingerprint,
		NotAfter: leaf.NotAfter.UTC(),
		NginxConfigTest: "passed",
		NginxReload: "success",
		TLSVerified: true,
		VerifyAddress: verifyAddress,
		VerifyPort: verifyPort,
		BackupDir: backupDir,
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

func validateNginxDeployment(payload nginxDeployPayload, bundle certificateBundle) (string, string, int, *x509.Certificate, string, error) {
	if payload.CertificateID == "" {
		return "", "", 0, nil, "", errors.New("managed certificate ID is required")
	}
	serverName, err := domain.NormalizeHostname(payload.ServerName)
	if err != nil || strings.HasPrefix(serverName, "*.") {
		return "", "", 0, nil, "", errors.New("a concrete certificate hostname is required")
	}
	verifyAddress := strings.TrimSpace(payload.VerifyAddress)
	if verifyAddress == "" {
		verifyAddress = "127.0.0.1"
	}
	verifyAddress, err = domain.NormalizeHostname(verifyAddress)
	if err != nil {
		return "", "", 0, nil, "", errors.New("verification address must be a hostname or IP address")
	}
	verifyPort := payload.VerifyPort
	if verifyPort == 0 {
		verifyPort = 443
	}
	if err = domain.ValidatePort(verifyPort); err != nil {
		return "", "", 0, nil, "", err
	}
	if len(bundle.CertificatePEM) == 0 || len(bundle.CertificatePEM) > 1024*1024 ||
		len(bundle.PrivateKeyPEM) == 0 || len(bundle.PrivateKeyPEM) > 1024*1024 {
		return "", "", 0, nil, "", errors.New("certificate material is empty or exceeds the 1 MiB limit")
	}
	pair, err := tls.X509KeyPair([]byte(bundle.CertificatePEM), []byte(bundle.PrivateKeyPEM))
	if err != nil {
		return "", "", 0, nil, "", fmt.Errorf("certificate and private key do not form a valid pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return "", "", 0, nil, "", errors.New("certificate bundle does not contain a leaf certificate")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", "", 0, nil, "", fmt.Errorf("parse leaf certificate: %w", err)
	}
	if err = leaf.VerifyHostname(serverName); err != nil {
		return "", "", 0, nil, "", fmt.Errorf("certificate does not cover %s: %w", serverName, err)
	}
	now := time.Now().UTC()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return "", "", 0, nil, "", errors.New("certificate is not currently valid")
	}
	sum := sha256.Sum256(leaf.Raw)
	fingerprint := strings.ToUpper(hex.EncodeToString(sum[:]))
	expected := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(bundle.FingerprintSHA256), ":", ""))
	if expected == "" || expected != fingerprint {
		return "", "", 0, nil, "", errors.New("certificate fingerprint does not match the control center metadata")
	}
	return serverName, verifyAddress, verifyPort, leaf, fingerprint, nil
}

func ensureDirectory(path string, mode os.FileMode) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("path %s is not a real directory", path)
	}
	if info.Mode().Perm() == mode.Perm() && info.Mode()&os.ModeSetgid == mode&os.ModeSetgid {
		return nil
	}
	return os.Chmod(path, mode)
}

func ensureRegularOrMissing(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to replace non-regular certificate path %s", path)
	}
	return nil
}

func snapshotNginxFile(path, backupDir string) (nginxFileSnapshot, error) {
	snapshot := nginxFileSnapshot{path: path}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return snapshot, fmt.Errorf("refusing to back up non-regular certificate path %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return snapshot, err
	}
	snapshot.data = data
	snapshot.mode = info.Mode().Perm()
	snapshot.existed = true
	backupPath := filepath.Join(backupDir, filepath.Base(path))
	if err = atomicWriteNginxFile(backupPath, data, 0600); err != nil {
		return snapshot, fmt.Errorf("write backup for %s: %w", filepath.Base(path), err)
	}
	return snapshot, nil
}

func atomicWriteNginxFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".sslguard-*.tmp")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err = file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

func rollbackNginxDeployment(cause error, fullchain, privateKey nginxFileSnapshot, ops nginxDeploymentOps) error {
	var rollbackErrors []error
	if err := restoreNginxFile(fullchain); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("restore fullchain.pem: %w", err))
	}
	if err := restoreNginxFile(privateKey); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("restore privkey.pem: %w", err))
	}
	if len(rollbackErrors) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if output, err := ops.run(ctx, "nginx", "-t"); err != nil {
			rollbackErrors = append(rollbackErrors, commandFailure("nginx -t after rollback", output, err))
		} else if output, err := ops.run(ctx, "systemctl", "reload", "nginx"); err != nil {
			rollbackErrors = append(rollbackErrors, commandFailure("systemctl reload nginx after rollback", output, err))
		}
	}
	if len(rollbackErrors) > 0 {
		return errors.Join(append([]error{cause}, rollbackErrors...)...)
	}
	return fmt.Errorf("%w; previous certificate files restored and Nginx reloaded", cause)
}

func restoreNginxFile(snapshot nginxFileSnapshot) error {
	if !snapshot.existed {
		if err := os.Remove(snapshot.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return atomicWriteNginxFile(snapshot.path, snapshot.data, snapshot.mode)
}

func runNginxCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	switch {
	case name == "nginx" && len(args) == 1 && args[0] == "-t":
		return exec.CommandContext(ctx, "sudo", "-n", "/usr/sbin/nginx", "-t").CombinedOutput()
	case name == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "nginx":
		return exec.CommandContext(ctx, "sudo", "-n", "/usr/bin/systemctl", "reload", "nginx").CombinedOutput()
	default:
		return nil, errors.New("unsupported local Nginx deployment command")
	}
}

func commandFailure(command string, output []byte, err error) error {
	message := strings.TrimSpace(string(output))
	if len(message) > 2048 {
		message = message[:2048]
	}
	if message == "" {
		return fmt.Errorf("%s failed: %w", command, err)
	}
	return fmt.Errorf("%s failed: %s: %w", command, message, err)
}

func verifyNginxTLS(ctx context.Context, address, serverName string, port int, expectedFingerprint string) error {
	target := net.JoinHostPort(address, strconv.Itoa(port))
	verifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var lastErr error
	for {
		dialCtx, dialCancel := context.WithTimeout(verifyCtx, time.Second)
		conn, err := (&tls.Dialer{
			NetDialer: &net.Dialer{Timeout: time.Second},
			Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName},
		}).DialContext(dialCtx, "tcp", target)
		dialCancel()
		if err == nil {
			tlsConn, ok := conn.(*tls.Conn)
			if !ok {
				_ = conn.Close()
				return errors.New("TLS verification did not return a TLS connection")
			}
			state := tlsConn.ConnectionState()
			if len(state.PeerCertificates) == 0 {
				lastErr = errors.New("TLS endpoint did not present a certificate")
			} else {
				sum := sha256.Sum256(state.PeerCertificates[0].Raw)
				actual := strings.ToUpper(hex.EncodeToString(sum[:]))
				if actual == expectedFingerprint {
					_ = conn.Close()
					return nil
				}
				lastErr = fmt.Errorf("served certificate fingerprint mismatch: expected %s, got %s", expectedFingerprint, actual)
			}
			_ = conn.Close()
		} else {
			lastErr = err
		}

		select {
		case <-verifyCtx.Done():
			return fmt.Errorf("TLS verification did not observe the expected certificate within 10 seconds: %w", lastErr)
		case <-time.After(200 * time.Millisecond):
		}
	}
}
