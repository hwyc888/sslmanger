package security

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentTaskSigningKeyPersistsAcrossLoads(t *testing.T) {
	dataDir := t.TempDir()
	first, err := EnsureAgentTaskSigningKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EnsureAgentTaskSigningKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("EnsureAgentTaskSigningKey generated a different key for an existing data directory")
	}
	info, err := os.Stat(filepath.Join(dataDir, AgentTaskSigningKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatal("task signing key is not a regular file")
	}
}

func TestAgentTaskSignatureBindsTaskIdentityAndPayload(t *testing.T) {
	privateKey, err := GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := DecodeAgentTaskSigningPublicKey(mustEncodeTaskPublicKey(t, privateKey))
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2026, 12, 13, 6, 0, 0, 123, time.UTC)
	payload := json.RawMessage(`{"certificateId":"cert-1","serverName":"example.com"}`)
	signature, err := SignAgentTask(privateKey, "task-1", "agent-1", "nginx.deploy", payload, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyAgentTaskSignature(publicKey, "task-1", "agent-1", "nginx.deploy", payload, createdAt, signature) {
		t.Fatal("signature did not verify for the original task envelope")
	}

	tests := []struct {
		name      string
		taskID    string
		agentID   string
		kind      string
		payload   []byte
		createdAt time.Time
	}{
		{name: "task ID", taskID: "task-2", agentID: "agent-1", kind: "nginx.deploy", payload: payload, createdAt: createdAt},
		{name: "Agent ID", taskID: "task-1", agentID: "agent-2", kind: "nginx.deploy", payload: payload, createdAt: createdAt},
		{name: "task kind", taskID: "task-1", agentID: "agent-1", kind: "iis.deploy", payload: payload, createdAt: createdAt},
		{name: "payload", taskID: "task-1", agentID: "agent-1", kind: "nginx.deploy", payload: []byte(`{"certificateId":"other-cert"}`), createdAt: createdAt},
		{name: "creation time", taskID: "task-1", agentID: "agent-1", kind: "nginx.deploy", payload: payload, createdAt: createdAt.Add(time.Second)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if VerifyAgentTaskSignature(publicKey, test.taskID, test.agentID, test.kind, test.payload, test.createdAt, signature) {
				t.Fatal("modified task envelope unexpectedly verified")
			}
		})
	}
}

func TestAgentTaskSignatureSurvivesJSONDeliveryCanonicalization(t *testing.T) {
	privateKey, err := GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := DecodeAgentTaskSigningPublicKey(mustEncodeTaskPublicKey(t, privateKey))
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2026, 12, 13, 6, 15, 0, 987, time.UTC)
	payload := json.RawMessage(`{ "html": "<tag>&", "number": 1 }`)
	signature, err := SignAgentTask(privateKey, "task-json", "agent-json", "nginx.deploy", payload, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(struct {
		Payload json.RawMessage `json:"payload"`
	}{Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	var delivered struct {
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(wire, &delivered); err != nil {
		t.Fatal(err)
	}
	if !VerifyAgentTaskSignature(publicKey, "task-json", "agent-json", "nginx.deploy", delivered.Payload, createdAt, signature) {
		t.Fatalf("signature failed after JSON delivery canonicalization: payload=%s", delivered.Payload)
	}
}

func TestAgentTaskSigningRejectsInvalidKeysAndPayloads(t *testing.T) {
	privateKey, err := GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignAgentTask(privateKey[:10], "task-1", "agent-1", "agent.ping", []byte(`{}`), time.Now()); err == nil {
		t.Fatal("invalid private key should be rejected")
	}
	if _, err := SignAgentTask(privateKey, "task-1", "agent-1", "agent.ping", []byte(`{invalid}`), time.Now()); err == nil {
		t.Fatal("invalid task payload should be rejected")
	}
	if VerifyAgentTaskSignature(nil, "task-1", "agent-1", "agent.ping", []byte(`{}`), time.Now(), "bad") {
		t.Fatal("invalid public key should not verify")
	}
}

func TestEnsureAgentTaskSigningKeyRejectsInvalidExistingFile(t *testing.T) {
	dataDir := t.TempDir()
	path := filepath.Join(dataDir, AgentTaskSigningKeyFile)
	if err := os.WriteFile(path, []byte("not-a-private-key"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureAgentTaskSigningKey(dataDir); err == nil {
		t.Fatal("invalid existing signing key should be rejected, not replaced")
	}
	if err := os.WriteFile(path, make([]byte, ed25519.PrivateKeySize), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureAgentTaskSigningKey(dataDir); err == nil {
		t.Fatal("inconsistent Ed25519 private key contents should be rejected")
	}
}

func mustEncodeTaskPublicKey(t *testing.T, privateKey ed25519.PrivateKey) string {
	t.Helper()
	encoded, err := EncodeAgentTaskSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
