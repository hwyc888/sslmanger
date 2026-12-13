package agentupdate

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/security"
)

func TestParseVersionRequiresStrictSemanticVersion(t *testing.T) {
	valid := []string{"0.7.0", "12.34.56", "1.0.100"}
	for _, value := range valid {
		if _, ok := parseVersion(value); !ok {
			t.Errorf("parseVersion(%q) rejected a valid release version", value)
		}
	}
	invalid := []string{"", "v0.7.0", "0.7", "0.7.0-rc.1", "01.7.0", "0.x.0", "0.7.0/../x"}
	for _, value := range invalid {
		if _, ok := parseVersion(value); ok {
			t.Errorf("parseVersion(%q) accepted an invalid release version", value)
		}
	}
}

func TestPrepareRejectsUnsignedOrTamperedUpgradeBeforeDownload(t *testing.T) {
	dataDir := t.TempDir()
	privateKey, err := security.GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	writeAgentUpdateConfig(t, dataDir, "agent-1", privateKey)
	task := makeSignedUpgradeTask(t, privateKey, "agent-1", "0.7.0", strings.Repeat("a", 64))
	task.Signature = "invalid-signature"
	_, err = Prepare(context.Background(), dataDir, "0.6.0", task)
	if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("Prepare error=%v, want signature verification failure", err)
	}
	if _, err := os.Lstat(filepath.Join(dataDir, "updates")); !os.IsNotExist(err) {
		t.Fatalf("invalid task created update files: %v", err)
	}
}

func TestPrepareTreatsAlreadyInstalledVersionAsIdempotent(t *testing.T) {
	dataDir := t.TempDir()
	privateKey, err := security.GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	writeAgentUpdateConfig(t, dataDir, "agent-1", privateKey)
	task := makeSignedUpgradeTask(t, privateKey, "agent-1", "0.6.0", strings.Repeat("b", 64))
	result, err := Prepare(context.Background(), dataDir, "0.6.0", task)
	if err != nil {
		t.Fatal(err)
	}
	var response map[string]string
	if err := json.Unmarshal(result, &response); err != nil {
		t.Fatal(err)
	}
	if response["status"] != "already_installed" || response["version"] != "0.6.0" {
		t.Fatalf("unexpected idempotent upgrade result: %#v", response)
	}
}

func TestVerifyPendingBindsUpgradeToAgentAndPayload(t *testing.T) {
	dataDir := t.TempDir()
	privateKey, err := security.GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	writeAgentUpdateConfig(t, dataDir, "agent-1", privateKey)
	task := makeSignedUpgradeTask(t, privateKey, "agent-1", "0.7.0", strings.Repeat("c", 64))
	if err := os.MkdirAll(filepath.Join(dataDir, "updates"), 0700); err != nil {
		t.Fatal(err)
	}
	writePendingTask(t, dataDir, task)
	_, payload, err := verifyPending(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if payload.Version != "0.7.0" || payload.SHA256 != strings.Repeat("c", 64) {
		t.Fatalf("unexpected verified update payload: %#v", payload)
	}
	task.LeaseToken = ""
	writePendingTask(t, dataDir, task)
	if _, _, err := verifyPending(dataDir); err == nil {
		t.Fatal("pending task without a lease token unexpectedly verified")
	}
	task.LeaseToken = "lease-upgrade-test"

	task.Payload = json.RawMessage(`{"version":"0.8.0","sha256":"` + strings.Repeat("c", 64) + `"}`)
	writePendingTask(t, dataDir, task)
	if _, _, err := verifyPending(dataDir); err == nil {
		t.Fatal("tampered pending task unexpectedly verified")
	}
}

func TestRefreshPendingLeasePreservesSignedUpgradeEnvelope(t *testing.T) {
	dataDir := t.TempDir()
	privateKey, err := security.GenerateAgentTaskSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	writeAgentUpdateConfig(t, dataDir, "agent-1", privateKey)
	task := makeSignedUpgradeTask(t, privateKey, "agent-1", "0.7.0", strings.Repeat("d", 64))
	if err := os.MkdirAll(filepath.Join(dataDir, "updates"), 0700); err != nil {
		t.Fatal(err)
	}
	writePendingTask(t, dataDir, task)
	if err := RefreshPendingLease(dataDir, task.ID, "lease-refreshed"); err != nil {
		t.Fatal(err)
	}
	refreshed, _, err := PendingTask(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.LeaseToken != "lease-refreshed" || refreshed.Signature != task.Signature {
		t.Fatalf("pending task lease refresh changed signed fields: %#v", refreshed)
	}
}

func TestReleaseRedirectAllowsOnlyTrustedHTTPSHosts(t *testing.T) {
	allowed := []string{
		"https://github.com/hwyc888/sslmanger/releases/download/v0.7.0/asset",
		"https://release-assets.githubusercontent.com/download/asset",
		"https://objects.githubusercontent.com/download/asset",
	}
	for _, raw := range allowed {
		request := mustURLRequest(t, raw)
		if err := checkReleaseRedirect(request, []*http.Request{{URL: mustURL(t, "https://github.com/")}}); err != nil {
			t.Errorf("trusted redirect %q rejected: %v", raw, err)
		}
	}
	rejected := []string{
		"http://github.com/release",
		"https://evil.example/release",
		"https://github.com:8443/release",
		"https://user:pass@github.com/release",
	}
	for _, raw := range rejected {
		request := mustURLRequest(t, raw)
		if err := checkReleaseRedirect(request, []*http.Request{{URL: mustURL(t, "https://github.com/")}}); err == nil {
			t.Errorf("untrusted redirect %q was accepted", raw)
		}
	}
}

func writeAgentUpdateConfig(t *testing.T, dataDir, agentID string, privateKey ed25519.PrivateKey) {
	t.Helper()
	publicKey, err := security.EncodeAgentTaskSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(AgentConfig{AgentID: agentID, TaskSigningPublicKey: publicKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "agent.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func makeSignedUpgradeTask(t *testing.T, privateKey ed25519.PrivateKey, agentID, version, digest string) SignedTask {
	t.Helper()
	payload, err := json.Marshal(UpdatePayload{Version: version, SHA256: digest})
	if err != nil {
		t.Fatal(err)
	}
	task := SignedTask{
		ID: "upgrade-task-1", AgentID: agentID, Kind: "agent.upgrade",
		Payload: payload, LeaseToken: "lease-upgrade-test", CreatedAt: time.Date(2026, 12, 13, 7, 0, 0, 0, time.UTC),
	}
	task.Signature, err = security.SignAgentTask(privateKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return task
}

func writePendingTask(t *testing.T, dataDir string, task SignedTask) {
	t.Helper()
	data, err := json.Marshal(pendingUpdate{Task: task})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingPath(dataDir), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func mustURLRequest(t *testing.T, raw string) *http.Request {
	t.Helper()
	return &http.Request{URL: mustURL(t, raw)}
}
