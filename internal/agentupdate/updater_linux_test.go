//go:build linux

package agentupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/security"
)

func TestLinuxUpdaterRollsBackAfterSecondUnconfirmedStart(t *testing.T) {
	dataDir := t.TempDir()
	binDir := filepath.Join(dataDir, "bin")
	updatesDir := filepath.Join(dataDir, "updates")
	for _, dir := range []string{binDir, updatesDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	current := filepath.Join(binDir, "sslguard-agent")
	staged := stagedBinaryPath(dataDir)
	writeVersionScript(t, current, "0.6.0")
	writeVersionScript(t, staged, "0.7.0")
	stagedBytes, err := os.ReadFile(staged)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(stagedBytes)
	privateKey, err := security.GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	writeAgentUpdateConfig(t, dataDir, "agent-linux", privateKey)
	payload, err := json.Marshal(UpdatePayload{Version: "0.7.0", SHA256: hex.EncodeToString(digest[:])})
	if err != nil {
		t.Fatal(err)
	}
	task := SignedTask{
		ID: "linux-upgrade-task", AgentID: "agent-linux", Kind: "agent.upgrade",
		Payload: payload, LeaseToken: "lease-linux-upgrade", CreatedAt: time.Date(2026, 12, 13, 7, 10, 0, 0, time.UTC),
	}
	task.Signature, err = security.SignAgentTask(privateKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	writePendingTask(t, dataDir, task)

	if err := stageUpdate(dataDir); err != nil {
		t.Fatalf("stage update: %v", err)
	}
	if version, err := currentBinaryVersion(current); err != nil || version != "0.7.0" {
		t.Fatalf("staged version=%q err=%v, want 0.7.0", version, err)
	}
	if err := prepareStartup(dataDir); err != nil {
		t.Fatalf("first startup preparation: %v", err)
	}
	stateBytes, err := os.ReadFile(statePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	var state updateState
	if err := json.Unmarshal(stateBytes, &state); err != nil {
		t.Fatal(err)
	}
	if state.Attempts != 1 {
		t.Fatalf("startup attempts=%d, want 1", state.Attempts)
	}
	if err := prepareStartup(dataDir); err != nil {
		t.Fatalf("rollback after unconfirmed restart: %v", err)
	}
	if version, err := currentBinaryVersion(current); err != nil || version != "0.6.0" {
		t.Fatalf("rollback version=%q err=%v, want 0.6.0", version, err)
	}
	for _, path := range []string{statePath(dataDir), pendingPath(dataDir), previousBinaryPath(dataDir)} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("rollback left update state %s: %v", path, err)
		}
	}
}

func TestLinuxUpdaterKeepsPendingTaskUntilServerAcknowledgement(t *testing.T) {
	dataDir := t.TempDir()
	binDir := filepath.Join(dataDir, "bin")
	updatesDir := filepath.Join(dataDir, "updates")
	for _, dir := range []string{binDir, updatesDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	current := filepath.Join(binDir, "sslguard-agent")
	staged := stagedBinaryPath(dataDir)
	writeVersionScript(t, current, "0.6.0")
	writeVersionScript(t, staged, "0.7.0")
	stagedBytes, err := os.ReadFile(staged)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(stagedBytes)
	privateKey, err := security.GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	writeAgentUpdateConfig(t, dataDir, "agent-confirm", privateKey)
	payload, err := json.Marshal(UpdatePayload{Version: "0.7.0", SHA256: hex.EncodeToString(digest[:])})
	if err != nil {
		t.Fatal(err)
	}
	task := SignedTask{
		ID: "linux-confirm-task", AgentID: "agent-confirm", Kind: "agent.upgrade",
		Payload: payload, LeaseToken: "lease-confirm-task",
		CreatedAt: time.Date(2026, 12, 13, 7, 20, 0, 0, time.UTC),
	}
	task.Signature, err = security.SignAgentTask(privateKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	writePendingTask(t, dataDir, task)
	if err := stageUpdate(dataDir); err != nil {
		t.Fatal(err)
	}
	if err := prepareStartup(dataDir); err != nil {
		t.Fatal(err)
	}
	if err := confirmUpdate(dataDir); err != nil {
		t.Fatalf("confirm update: %v", err)
	}
	if _, err := os.Lstat(statePath(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("confirmed update still has rollback state: %v", err)
	}
	if _, err := os.Lstat(previousBinaryPath(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("confirmed update still has previous binary: %v", err)
	}
	if _, err := os.Lstat(pendingPath(dataDir)); err != nil {
		t.Fatalf("pending task should remain until server acknowledgement: %v", err)
	}
	if err := Cleanup(dataDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(pendingPath(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("pending task was not cleaned after acknowledgement: %v", err)
	}
}

func writeVersionScript(t *testing.T, path, version string) {
	t.Helper()
	content := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"SSLGuard Agent " + version + " (test)\"; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(path, []byte(content), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
}
