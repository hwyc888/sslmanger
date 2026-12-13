package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/security"
)

func TestPollExecutesAndAcknowledgesSignedPingTask(t *testing.T) {
	privateKey, publicKey := newTaskSigningKey(t)
	createdAt := time.Now().UTC()
	payload := json.RawMessage(`{}`)
	signature, err := security.SignAgentTask(privateKey, "task-1", "agent-1", "agent.ping", payload, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	var completion map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/tasks/poll":
			if got := r.Header.Get(security.AgentTaskSigningProtocolHeader); got != security.AgentTaskSigningProtocolVersion {
				t.Errorf("task poll signing protocol=%q, want %q", got, security.AgentTaskSigningProtocolVersion)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"taskSigningPublicKey": publicKey,
				"tasks": []any{map[string]any{
					"id": "task-1", "agentId": "agent-1", "kind": "agent.ping", "payload": payload,
					"createdAt": createdAt, "signature": signature, "attempts": 1, "leaseToken": "lease-1",
				}},
			})
		case "/api/v1/agent/tasks/task-1/complete":
			if err := json.NewDecoder(r.Body).Decode(&completion); err != nil {
				t.Errorf("decode completion: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := Config{ServerURL: server.URL, AgentID: "agent-1"}
	configPath := filepath.Join(t.TempDir(), "agent.json")
	if err := poll(context.Background(), server.Client(), &cfg, configPath); err != nil {
		t.Fatal(err)
	}
	if cfg.TaskSigningPublicKey != publicKey {
		t.Fatal("first successful poll did not pin the server task signing key")
	}
	var persisted Config
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(configBytes, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.TaskSigningPublicKey != publicKey {
		t.Fatal("task signing key pin was not persisted to the Agent config")
	}
	if completion["leaseToken"] != "lease-1" || completion["status"] != "succeeded" {
		t.Fatalf("unexpected task completion: %#v", completion)
	}
	result, ok := completion["result"].(map[string]any)
	if !ok || result["agentId"] != "agent-1" || result["version"] != Version {
		t.Fatalf("unexpected ping result: %#v", completion["result"])
	}
}

func TestPollFailsClosedForUnsupportedSignedTaskKinds(t *testing.T) {
	privateKey, publicKey := newTaskSigningKey(t)
	createdAt := time.Now().UTC()
	payload := json.RawMessage(`{}`)
	signature, err := security.SignAgentTask(privateKey, "task-2", "agent-1", "system.exec", payload, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	var completion map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/tasks/poll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"taskSigningPublicKey": publicKey,
				"tasks": []any{map[string]any{
					"id": "task-2", "agentId": "agent-1", "kind": "system.exec", "payload": payload,
					"createdAt": createdAt, "signature": signature, "attempts": 1, "leaseToken": "lease-2",
				}},
			})
		case "/api/v1/agent/tasks/task-2/complete":
			if err := json.NewDecoder(r.Body).Decode(&completion); err != nil {
				t.Errorf("decode completion: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := Config{ServerURL: server.URL, AgentID: "agent-1"}
	if err := poll(context.Background(), server.Client(), &cfg, ""); err != nil {
		t.Fatal(err)
	}
	if completion["status"] != "failed" || completion["error"] == nil {
		t.Fatalf("unsupported task should be rejected: %#v", completion)
	}
}

func TestPollRejectsTamperedTaskPayloadBeforeExecution(t *testing.T) {
	privateKey, publicKey := newTaskSigningKey(t)
	createdAt := time.Now().UTC()
	signature, err := security.SignAgentTask(privateKey, "task-tampered", "agent-1", "agent.ping", []byte(`{}`), createdAt)
	if err != nil {
		t.Fatal(err)
	}
	var completion map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/tasks/poll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"taskSigningPublicKey": publicKey,
				"tasks": []any{map[string]any{
					"id": "task-tampered", "agentId": "agent-1", "kind": "agent.ping",
					"payload": json.RawMessage(`{"changed":true}`), "createdAt": createdAt,
					"signature": signature, "attempts": 1, "leaseToken": "lease-tampered",
				}},
			})
		case "/api/v1/agent/tasks/task-tampered/complete":
			if err := json.NewDecoder(r.Body).Decode(&completion); err != nil {
				t.Errorf("decode completion: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := Config{ServerURL: server.URL, AgentID: "agent-1"}
	if err := poll(context.Background(), server.Client(), &cfg, ""); err != nil {
		t.Fatal(err)
	}
	if completion["status"] != "failed" || !strings.Contains(completion["error"].(string), "signature verification failed") {
		t.Fatalf("tampered task was not rejected: %#v", completion)
	}
}

func TestPollRejectsChangedPinnedServerSigningKey(t *testing.T) {
	_, pinnedKey := newTaskSigningKey(t)
	_, changedKey := newTaskSigningKey(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/tasks/poll" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"taskSigningPublicKey": changedKey,
			"tasks": []any{},
		})
	}))
	defer server.Close()

	cfg := Config{ServerURL: server.URL, AgentID: "agent-1", TaskSigningPublicKey: pinnedKey}
	err := poll(context.Background(), server.Client(), &cfg, "")
	if err == nil || !strings.Contains(err.Error(), "signing key changed") {
		t.Fatalf("poll error=%v, want pinned-key change rejection", err)
	}
}

func TestExecuteTaskTreatsAlreadyInstalledUpgradeAsIdempotent(t *testing.T) {
	privateKey, publicKey := newTaskSigningKey(t)
	dataDir := t.TempDir()
	configData, err := json.Marshal(Config{
		AgentID: "agent-1", TaskSigningPublicKey: publicKey,
		CertFile: filepath.Join(dataDir, "agent.crt"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "agent.json"), configData, 0600); err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(`{"version":"` + Version + `","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`)
	createdAt := time.Now().UTC()
	task := agentTask{
		ID: "upgrade-same-version", AgentID: "agent-1", Kind: "agent.upgrade",
		Payload: payload, CreatedAt: createdAt, LeaseToken: "lease-upgrade-same-version",
	}
	task.Signature, err = security.SignAgentTask(privateKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	status, result, taskErr := executeTask(context.Background(), nil, Config{
		AgentID: "agent-1", CertFile: filepath.Join(dataDir, "agent.crt"),
		TaskSigningPublicKey: publicKey,
	}, task)
	if taskErr != nil || status != "succeeded" {
		t.Fatalf("executeTask status=%q err=%v", status, taskErr)
	}
	var updateResult map[string]string
	if err := json.Unmarshal(result, &updateResult); err != nil {
		t.Fatal(err)
	}
	if updateResult["status"] != "already_installed" {
		t.Fatalf("unexpected idempotent update result: %#v", updateResult)
	}
}

func TestFetchTaskCertificateUsesActiveLeaseToken(t *testing.T) {
	var requestBody map[string]string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/tasks/task-1/certificate" {
			t.Errorf("unexpected certificate request: %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&requestBody); err != nil {
			t.Errorf("decode certificate request: %v", err)
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(certificateBundle{
			CertificatePEM: "certificate-pem",
			PrivateKeyPEM: "private-key-pem",
			FingerprintSHA256: "ABCDEF",
		})
	}))
	defer server.Close()

	bundle, err := fetchTaskCertificate(context.Background(), server.Client(), Config{ServerURL: server.URL}, agentTask{
		ID: "task-1", LeaseToken: "lease-token-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if requestBody["leaseToken"] != "lease-token-1" {
		t.Fatalf("certificate request did not carry the active lease token: %#v", requestBody)
	}
	if bundle.CertificatePEM != "certificate-pem" || bundle.PrivateKeyPEM != "private-key-pem" || bundle.FingerprintSHA256 != "ABCDEF" {
		t.Fatalf("unexpected certificate bundle: %#v", bundle)
	}
}

func newTaskSigningKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	privateKey, err := security.GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := security.EncodeAgentTaskSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return privateKey, publicKey
}
