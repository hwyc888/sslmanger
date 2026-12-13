package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/agentupdate"
	"github.com/hwyc888/sslmanger/internal/security"
)

var Version = "0.7.0"

var errAgentUpgradeRestart = errors.New("Agent upgrade staged; restarting service")

type Config struct {
	ServerURL    string `json:"serverUrl"`
	AgentID      string `json:"agentId"`
	Name         string `json:"name"`
	CertFile     string `json:"certFile"`
	KeyFile      string `json:"keyFile"`
	ServerCAFile string `json:"serverCaFile,omitempty"`
	TaskSigningPublicKey string `json:"taskSigningPublicKey,omitempty"`
}


type agentTask struct {
	ID         string          `json:"id"`
	AgentID    string          `json:"agentId"`
	Kind       string          `json:"kind"`
	Payload    json.RawMessage `json:"payload"`
	CreatedAt  time.Time       `json:"createdAt"`
	Signature  string          `json:"signature"`
	Attempts   int             `json:"attempts"`
	LeaseToken string          `json:"leaseToken"`
}

type certificateBundle struct {
	CertificatePEM    string `json:"certificatePem"`
	PrivateKeyPEM     string `json:"privateKeyPem"`
	FingerprintSHA256 string `json:"fingerprintSha256"`
}

type nginxDeployPayload struct {
	CertificateID string `json:"certificateId"`
	ServerName    string `json:"serverName"`
	VerifyAddress string `json:"verifyAddress"`
	VerifyPort    int    `json:"verifyPort"`
}

type iisDeployPayload struct {
	CertificateID string `json:"certificateId"`
	SiteName string `json:"siteName"`
	ServerName string `json:"serverName"`
	HTTPSPort int `json:"httpsPort"`
	VerifyAddress string `json:"verifyAddress"`
	VerifyPort int `json:"verifyPort"`
}

type taskPollResponse struct {
	Tasks                []agentTask `json:"tasks"`
	TaskSigningPublicKey string      `json:"taskSigningPublicKey"`
}

type enrollResponse struct {
	AgentID               string `json:"agentId"`
	ClientCertificatePEM  string `json:"clientCertificatePem"`
	AgentCACertificatePEM string `json:"agentCACertificatePem"`
}

func Enroll(ctx context.Context, serverURL, token, name, serverCAFile, dataDir string) (string, error) {
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if !strings.HasPrefix(serverURL, "https://") {
		return "", fmt.Errorf("server URL must use https://")
	}
	if token == "" || name == "" {
		return "", fmt.Errorf("enrollment token and agent name are required")
	}
	roots, err := loadRoots(serverCAFile)
	if err != nil {
		return "", err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		return "", err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	body, _ := json.Marshal(map[string]string{"name": name, "os": runtime.GOOS, "arch": runtime.GOARCH, "csrPem": string(csrPEM)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/api/v1/agent/enroll", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	responseBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("enrollment failed (%s): %s", resp.Status, strings.TrimSpace(string(responseBody)))
	}
	var result enrollResponse
	if err = json.Unmarshal(responseBody, &result); err != nil {
		return "", err
	}
	if result.AgentID == "" || result.ClientCertificatePEM == "" {
		return "", fmt.Errorf("server returned incomplete enrollment response")
	}
	if err = os.MkdirAll(dataDir, 0700); err != nil {
		return "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	certPath := filepath.Join(dataDir, "agent.crt")
	keyPath := filepath.Join(dataDir, "agent.key")
	configPath := filepath.Join(dataDir, "agent.json")
	if err = writeSecure(certPath, []byte(result.ClientCertificatePEM), 0600); err != nil {
		return "", err
	}
	if err = writeSecure(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return "", err
	}
	caPath := ""
	if serverCAFile != "" {
		caBytes, readErr := os.ReadFile(serverCAFile)
		if readErr != nil {
			return "", readErr
		}
		caPath = filepath.Join(dataDir, "server-ca.crt")
		if err = writeSecure(caPath, caBytes, 0600); err != nil {
			return "", err
		}
	}
	cfg := Config{ServerURL: serverURL, AgentID: result.AgentID, Name: name, CertFile: certPath, KeyFile: keyPath, ServerCAFile: caPath}
	configBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	if err = writeSecure(configPath, configBytes, 0600); err != nil {
		return "", err
	}
	return configPath, nil
}

func Run(ctx context.Context, configPath string) error {
	b, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var cfg Config
	if err = json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return err
	}
	roots, err := loadRoots(cfg.ServerCAFile)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pair}}}}
	dataDir := filepath.Dir(cfg.CertFile)
	pendingUpgrade := agentupdate.HasPending(dataDir)
	pendingNeedsConfirmation := agentupdate.NeedsConfirmation(dataDir)
	if pendingNeedsConfirmation && !pendingUpgrade {
		return errors.New("Agent update rollback state exists without pending task metadata")
	}
	if pendingUpgrade {
		if _, _, err := agentupdate.PendingTask(dataDir); err != nil {
			if !agentupdate.NeedsConfirmation(dataDir) {
				_ = agentupdate.Cancel(dataDir)
			}
			return fmt.Errorf("validate pending Agent upgrade: %w", err)
		}
	}
	startupDeadline := time.Time{}
	if pendingNeedsConfirmation {
		startupDeadline = time.Now().Add(90 * time.Second)
	}
	heartbeatTicker := time.NewTicker(30 * time.Second)
	defer heartbeatTicker.Stop()
	pollTicker := time.NewTicker(15 * time.Second)
	defer pollTicker.Stop()
	backoff := 2 * time.Second
	for {
		if err := heartbeat(ctx, client, cfg); err != nil {
			if pendingNeedsConfirmation && time.Now().After(startupDeadline) {
				return fmt.Errorf("updated Agent did not reconnect within 90 seconds: %w", err)
			}
			slog.Warn("agent heartbeat failed; will retry", "error", err, "retryIn", backoff)
			if !wait(ctx, backoff) {
				return nil
			}
			backoff = nextBackoff(backoff)
			continue
		}
		if err := poll(ctx, client, &cfg, configPath); err != nil {
			if errors.Is(err, errAgentUpgradeRestart) {
				return err
			}
			if pendingNeedsConfirmation && time.Now().After(startupDeadline) {
				return fmt.Errorf("updated Agent did not complete its first task poll within 90 seconds: %w", err)
			}
			slog.Warn("agent task poll failed; will retry", "error", err, "retryIn", backoff)
			if !wait(ctx, backoff) {
				return nil
			}
			backoff = nextBackoff(backoff)
			continue
		}
		break
	}
	if pendingUpgrade && agentupdate.HasPending(dataDir) {
		if err := reconcilePendingUpgrade(ctx, client, cfg, dataDir); err != nil {
			if agentupdate.NeedsConfirmation(dataDir) {
				return fmt.Errorf("confirm Agent upgrade: %w", err)
			}
			slog.Warn("Agent upgrade acknowledgement will be retried", "error", err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-heartbeatTicker.C:
			if err := heartbeat(ctx, client, cfg); err != nil {
				slog.Warn("agent heartbeat failed", "error", err)
			}
		case <-pollTicker.C:
			if err := poll(ctx, client, &cfg, configPath); errors.Is(err, errAgentUpgradeRestart) {
				return err
			} else if err != nil {
				slog.Warn("agent task poll failed", "error", err)
			} else if agentupdate.HasPending(dataDir) {
				if err := reconcilePendingUpgrade(ctx, client, cfg, dataDir); err != nil {
					if agentupdate.NeedsConfirmation(dataDir) {
						return fmt.Errorf("confirm Agent upgrade: %w", err)
					}
					slog.Warn("Agent upgrade acknowledgement will be retried", "error", err)
				}
			}
		}
	}
}

func heartbeat(ctx context.Context, client *http.Client, cfg Config) error {
	return postJSON(ctx, client, cfg.ServerURL+"/api/v1/agent/heartbeat", map[string]string{"version": Version}, nil)
}

func poll(ctx context.Context, client *http.Client, cfg *Config, configPath string) error {
	if cfg == nil {
		return errors.New("Agent configuration is required")
	}
	var response taskPollResponse
	if err := postJSONWithHeaders(ctx, client, cfg.ServerURL+"/api/v1/agent/tasks/poll", map[string]string{}, map[string]string{
		security.AgentTaskSigningProtocolHeader: security.AgentTaskSigningProtocolVersion,
	}, &response); err != nil {
		return err
	}
	serverPublicKey, err := security.DecodeAgentTaskSigningPublicKey(response.TaskSigningPublicKey)
	if err != nil {
		return fmt.Errorf("control center did not provide a valid Agent task signing key: %w", err)
	}
	if cfg.TaskSigningPublicKey == "" {
		cfg.TaskSigningPublicKey = response.TaskSigningPublicKey
		if configPath != "" {
			configBytes, marshalErr := json.MarshalIndent(cfg, "", "  ")
			if marshalErr != nil {
				return marshalErr
			}
			if writeErr := writeSecure(configPath, configBytes, 0600); writeErr != nil {
				return fmt.Errorf("persist Agent task signing key pin: %w", writeErr)
			}
		}
	} else {
		pinnedPublicKey, decodeErr := security.DecodeAgentTaskSigningPublicKey(cfg.TaskSigningPublicKey)
		if decodeErr != nil {
			return fmt.Errorf("decode pinned Agent task signing key: %w", decodeErr)
		}
		if !bytes.Equal(pinnedPublicKey, serverPublicKey) {
			return errors.New("control center Agent task signing key changed; refusing to execute tasks")
		}
	}
	for _, task := range response.Tasks {
		status, result, taskErr := executeTask(ctx, client, *cfg, task)
		updateAlreadyInstalled := false
		if task.Kind == "agent.upgrade" && taskErr == nil {
			var updateResult struct {
				Status string `json:"status"`
			}
			if err := json.Unmarshal(result, &updateResult); err != nil {
				status, taskErr = "failed", fmt.Errorf("decode Agent upgrade result: %w", err)
			} else if updateResult.Status == "verified" {
				if err := agentupdate.Launch(filepath.Dir(cfg.CertFile)); err != nil {
					cancelErr := agentupdate.Cancel(filepath.Dir(cfg.CertFile))
					status, taskErr = "failed", fmt.Errorf("launch Agent updater: %w", err)
					if cancelErr != nil {
						taskErr = errors.Join(taskErr, fmt.Errorf("clean staged update: %w", cancelErr))
					}
				} else {
					return errAgentUpgradeRestart
				}
			} else if updateResult.Status == "already_installed" {
				updateAlreadyInstalled = true
				dataDir := filepath.Dir(cfg.CertFile)
				if agentupdate.HasPending(dataDir) {
					if err := agentupdate.RefreshPendingLease(dataDir, task.ID, task.LeaseToken); err != nil {
						status, taskErr = "failed", fmt.Errorf("refresh pending Agent upgrade lease: %w", err)
					} else if agentupdate.NeedsConfirmation(dataDir) {
						if err := agentupdate.Confirm(dataDir); err != nil {
							status, taskErr = "failed", fmt.Errorf("confirm installed Agent upgrade: %w", err)
						}
					}
				}
			} else {
				status, taskErr = "failed", errors.New("Agent updater returned an unexpected verification status")
			}
		}
		completion := map[string]any{"leaseToken": task.LeaseToken, "status": status}
		if len(result) > 0 {
			completion["result"] = result
		}
		if taskErr != nil {
			message := taskErr.Error()
			if len(message) > 2048 {
				message = message[:2048]
			}
			completion["error"] = message
		}
		target := cfg.ServerURL + "/api/v1/agent/tasks/" + url.PathEscape(task.ID) + "/complete"
		if err := postJSON(ctx, client, target, completion, nil); err != nil {
			return fmt.Errorf("acknowledge task %s: %w", task.ID, err)
		}
		if task.Kind == "agent.upgrade" && status == "succeeded" && updateAlreadyInstalled && agentupdate.HasPending(filepath.Dir(cfg.CertFile)) {
			if err := agentupdate.Cleanup(filepath.Dir(cfg.CertFile)); err != nil {
				return fmt.Errorf("clean confirmed Agent upgrade metadata: %w", err)
			}
		}
	}
	return nil
}

func reconcilePendingUpgrade(ctx context.Context, client *http.Client, cfg Config, dataDir string) error {
	task, payload, err := agentupdate.PendingTask(dataDir)
	if err != nil {
		return err
	}
	if agentupdate.NeedsConfirmation(dataDir) {
		if err := agentupdate.Confirm(dataDir); err != nil {
			return err
		}
	}
	if Version != payload.Version {
		_ = agentupdate.Cancel(dataDir)
		completion := map[string]any{
			"leaseToken": task.LeaseToken,
			"status": "failed",
			"error": fmt.Sprintf("running Agent version %s does not match requested version %s", Version, payload.Version),
		}
		target := cfg.ServerURL + "/api/v1/agent/tasks/" + url.PathEscape(task.ID) + "/complete"
		if err := postJSON(ctx, client, target, completion, nil); err != nil {
			return err
		}
		return nil
	}
	completion := map[string]any{
		"leaseToken": task.LeaseToken,
		"status": "succeeded",
		"result": map[string]string{
			"version": payload.Version,
			"sha256": payload.SHA256,
			"status": "applied",
		},
	}
	target := cfg.ServerURL + "/api/v1/agent/tasks/" + url.PathEscape(task.ID) + "/complete"
	if err := postJSON(ctx, client, target, completion, nil); err != nil {
		return err
	}
	return agentupdate.Cleanup(dataDir)
}

func executeTask(ctx context.Context, client *http.Client, cfg Config, task agentTask) (string, json.RawMessage, error) {
	if task.AgentID != cfg.AgentID {
		return "failed", nil, errors.New("Agent task is addressed to a different Agent")
	}
	publicKey, err := security.DecodeAgentTaskSigningPublicKey(cfg.TaskSigningPublicKey)
	if err != nil {
		return "failed", nil, fmt.Errorf("decode pinned Agent task signing key: %w", err)
	}
	if !security.VerifyAgentTaskSignature(publicKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt, task.Signature) {
		return "failed", nil, errors.New("Agent task signature verification failed")
	}
	switch task.Kind {
	case "agent.ping":
		result, err := json.Marshal(map[string]any{
			"agentId": cfg.AgentID,
			"version": Version,
			"completedAt": time.Now().UTC(),
		})
		if err != nil {
			return "failed", nil, err
		}
		return "succeeded", json.RawMessage(result), nil
	case "nginx.deploy":
		var payload nginxDeployPayload
		if err := json.Unmarshal(task.Payload, &payload); err != nil {
			return "failed", nil, fmt.Errorf("decode Nginx deployment task: %w", err)
		}
		bundle, err := fetchTaskCertificate(ctx, client, cfg, task)
		if err != nil {
			return "failed", nil, err
		}
		result, err := deployNginx(ctx, payload, bundle)
		if err != nil {
			return "failed", nil, err
		}
		return "succeeded", result, nil
	case "agent.upgrade":
		result, err := agentupdate.Prepare(ctx, filepath.Dir(cfg.CertFile), Version, agentupdate.SignedTask{
			ID: task.ID, AgentID: task.AgentID, Kind: task.Kind, Payload: task.Payload,
			CreatedAt: task.CreatedAt, Signature: task.Signature, LeaseToken: task.LeaseToken,
		})
		if err != nil {
			return "failed", nil, err
		}
		return "succeeded", result, nil
	case "iis.deploy":
		var payload iisDeployPayload
		if err := json.Unmarshal(task.Payload, &payload); err != nil {
			return "failed", nil, fmt.Errorf("decode IIS deployment task: %w", err)
		}
		bundle, err := fetchTaskCertificate(ctx, client, cfg, task)
		if err != nil {
			return "failed", nil, err
		}
		result, err := deployIIS(ctx, payload, bundle)
		if err != nil {
			return "failed", nil, err
		}
		return "succeeded", result, nil
	default:
		return "failed", nil, fmt.Errorf("unsupported task kind %q", task.Kind)
	}
}

func fetchTaskCertificate(ctx context.Context, client *http.Client, cfg Config, task agentTask) (certificateBundle, error) {
	var bundle certificateBundle
	endpoint := cfg.ServerURL + "/api/v1/agent/tasks/" + url.PathEscape(task.ID) + "/certificate"
	if err := postJSON(ctx, client, endpoint, map[string]string{"leaseToken": task.LeaseToken}, &bundle); err != nil {
		return certificateBundle{}, fmt.Errorf("retrieve certificate for task %s: %w", task.ID, err)
	}
	if bundle.CertificatePEM == "" || bundle.PrivateKeyPEM == "" || bundle.FingerprintSHA256 == "" {
		return certificateBundle{}, errors.New("control center returned incomplete certificate material")
	}
	return bundle, nil
}

func postJSON(ctx context.Context, client *http.Client, url string, payload any, out any) error {
	return postJSONWithHeaders(ctx, client, url, payload, nil, out)
}

func postJSONWithHeaders(ctx context.Context, client *http.Client, url string, payload any, headers map[string]string, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	responseBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("agent API returned %s: %s", resp.Status, strings.TrimSpace(string(responseBody)))
	}
	if out != nil && len(responseBody) > 0 {
		return json.Unmarshal(responseBody, out)
	}
	return nil
}

func loadRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		return roots, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("no certificates found in CA file %s", path)
	}
	return roots, nil
}

func writeSecure(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func nextBackoff(current time.Duration) time.Duration {
	current *= 2
	if current > 60*time.Second {
		return 60 * time.Second
	}
	return current
}
