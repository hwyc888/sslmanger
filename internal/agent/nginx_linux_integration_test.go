//go:build linux && nginx_integration

package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDeployNginxWithRealNginx(t *testing.T) {
	nginxPath, err := exec.LookPath("nginx")
	if err != nil {
		t.Fatal("nginx must be installed for this integration test:", err)
	}
	root := t.TempDir()
	prefix := root + string(os.PathSeparator)
	certificateDir := filepath.Join(root, "certs")
	backupDir := filepath.Join(root, "backups")
	targetDir := filepath.Join(certificateDir, "example.com")
	if err := os.MkdirAll(targetDir, 0750); err != nil {
		t.Fatal(err)
	}
	initial := newNginxBundle(t, "example.com")
	fullchainPath := filepath.Join(targetDir, "fullchain.pem")
	privateKeyPath := filepath.Join(targetDir, "privkey.pem")
	if err := os.WriteFile(fullchainPath, []byte(initial.CertificatePEM), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, []byte(initial.PrivateKeyPEM), 0600); err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(root, "nginx.conf")
	config := fmt.Sprintf(`worker_processes 1;
pid %q;
error_log %q notice;
events {
    worker_connections 64;
}
http {
    access_log off;
    server {
        listen 127.0.0.1:%d ssl;
        server_name example.com;
        ssl_certificate %q;
        ssl_certificate_key %q;
        location / {
            return 200 "ok";
        }
    }
}
`, filepath.Join(root, "nginx.pid"), filepath.Join(root, "error.log"), port, fullchainPath, privateKeyPath)
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	start := exec.Command(nginxPath, "-c", configPath, "-p", prefix)
	if output, err := start.CombinedOutput(); err != nil {
		t.Fatalf("start real Nginx: %v: %s", err, output)
	}
	t.Cleanup(func() {
		command := exec.Command(nginxPath, "-s", "quit", "-c", configPath, "-p", prefix)
		if output, err := command.CombinedOutput(); err != nil && !strings.Contains(string(output), "invalid PID number") {
			t.Logf("stop Nginx: %v: %s", err, output)
		}
	})

	bundle := newNginxBundle(t, "example.com")
	ops := nginxDeploymentOps{
		certificateDir: certificateDir,
		backupDir: backupDir,
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			switch {
			case name == "nginx" && len(args) == 1 && args[0] == "-t":
				return exec.CommandContext(ctx, nginxPath, "-t", "-c", configPath, "-p", prefix).CombinedOutput()
			case name == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "nginx":
				return exec.CommandContext(ctx, nginxPath, "-s", "reload", "-c", configPath, "-p", prefix).CombinedOutput()
			default:
				return nil, errors.New("unexpected Nginx integration command")
			}
		},
		verify: func(ctx context.Context, address, serverName string, verifyPort int, expectedFingerprint string) error {
			deadline := time.Now().Add(10 * time.Second)
			var lastErr error
			for time.Now().Before(deadline) {
				dialCtx, cancel := context.WithTimeout(ctx, time.Second)
				dialer := &tls.Dialer{
					NetDialer: &net.Dialer{Timeout: time.Second},
					Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName, InsecureSkipVerify: true},
				}
				conn, dialErr := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(address, strconv.Itoa(verifyPort)))
				cancel()
				if dialErr == nil {
					tlsConn := conn.(*tls.Conn)
					state := tlsConn.ConnectionState()
					if len(state.PeerCertificates) > 0 {
						sum := sha256.Sum256(state.PeerCertificates[0].Raw)
						actual := strings.ToUpper(hex.EncodeToString(sum[:]))
						_ = conn.Close()
						if actual == expectedFingerprint {
							return nil
						}
						lastErr = fmt.Errorf("served fingerprint %s does not match %s", actual, expectedFingerprint)
					} else {
						_ = conn.Close()
						lastErr = errors.New("Nginx did not present a peer certificate")
					}
				} else {
					lastErr = dialErr
				}
				time.Sleep(100 * time.Millisecond)
			}
			return fmt.Errorf("real Nginx TLS verification timed out: %w", lastErr)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := deployNginxWithOps(ctx, nginxDeployPayload{
		CertificateID: "integration-cert",
		ServerName: "example.com",
		VerifyAddress: "127.0.0.1",
		VerifyPort: port,
	}, bundle, ops)
	if err != nil {
		output, _ := os.ReadFile(filepath.Join(root, "error.log"))
		t.Fatalf("real Nginx deployment failed: %v; nginx error log: %s", err, output)
	}
	var result nginxDeploymentResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if !result.TLSVerified || result.NginxConfigTest != "passed" || result.NginxReload != "success" {
		t.Fatalf("unexpected real Nginx deployment result: %#v", result)
	}

	request := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "example.com", InsecureSkipVerify: true},
	}}
	response, err := request.Get("https://127.0.0.1:" + strconv.Itoa(port) + "/")
	if err != nil {
		t.Fatal("request to reloaded Nginx failed:", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("Nginx status=%d, want 200", response.StatusCode)
	}
	deployed, err := os.ReadFile(fullchainPath)
	if err != nil || string(deployed) != bundle.CertificatePEM {
		t.Fatalf("deployed certificate file mismatch: err=%v", err)
	}
}
