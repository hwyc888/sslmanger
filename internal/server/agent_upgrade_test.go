package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestCreateAgentUpgradeRequiresBootstrapAdminAndSignsDigest(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "agent-upgrade.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateAgent(domain.Agent{
		ID: "agent-upgrade-1", Name: "upgrade-test", OS: "linux", Arch: "amd64",
		Version: "0.7.0", LastSeen: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "operator-upgrade", Name: "Operations", Role: "operator", CreatedAt: now,
	}, security.TokenHash("operator-upgrade-secret")); err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	body := `{"version":"0.8.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`

	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-upgrade-1/upgrade", strings.NewReader(body)))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("upgrade without Bootstrap Admin status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}
	operatorRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-upgrade-1/upgrade", strings.NewReader(body))
	operatorRequest.Header.Set("Authorization", "Bearer operator-upgrade-secret")
	operatorResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(operatorResponse, operatorRequest)
	if operatorResponse.Code != http.StatusForbidden {
		t.Fatalf("Operator upgrade status=%d body=%s, want %d", operatorResponse.Code, operatorResponse.Body.String(), http.StatusForbidden)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-upgrade-1/upgrade", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer bootstrap-secret")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("create Agent upgrade status=%d body=%s", response.Code, response.Body.String())
	}
	var created struct {
		Task domain.AgentTask `json:"task"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Task.ID == "" || created.Task.Kind != "agent.upgrade" || created.Task.AgentID != "agent-upgrade-1" || created.Task.Status != "queued" {
		t.Fatalf("unexpected Agent upgrade task: %#v", created.Task)
	}
	stored, err := store.GetAgentTaskByID(created.Task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !security.VerifyAgentTaskSignature(
		app.taskSigningPublicKey, stored.ID, stored.AgentID, stored.Kind,
		stored.Payload, stored.CreatedAt, stored.Signature,
	) {
		t.Fatal("Agent upgrade task signature did not verify")
	}
	var payload agentUpgradePayload
	if err := json.Unmarshal(stored.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Version != "0.8.0" || payload.SHA256 != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected signed upgrade payload: %#v", payload)
	}
	audit, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range audit {
		if entry.Actor == "bootstrap-admin" && entry.Action == "agent.upgrade.queue" &&
			entry.Resource == "agent-upgrade-1/0.8.0" && entry.Result == "queued" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Agent upgrade queue was not audited: %#v", audit)
	}
	duplicateRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-upgrade-1/upgrade", strings.NewReader(body))
	duplicateRequest.Header.Set("Authorization", "Bearer bootstrap-secret")
	duplicateResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(duplicateResponse, duplicateRequest)
	if duplicateResponse.Code != http.StatusConflict {
		t.Fatalf("duplicate active upgrade status=%d body=%s", duplicateResponse.Code, duplicateResponse.Body.String())
	}
}

func TestCreateAgentUpgradeRejectsInvalidTargetAndDigest(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "agent-upgrade-validation.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	for _, item := range []domain.Agent{
		{ID: "agent-linux", Name: "linux", OS: "linux", Arch: "amd64", Version: "0.7.0", LastSeen: now, CreatedAt: now},
		{ID: "agent-arm", Name: "arm", OS: "linux", Arch: "arm64", Version: "0.7.0", LastSeen: now, CreatedAt: now},
		{ID: "agent-old", Name: "old", OS: "linux", Arch: "amd64", Version: "0.6.9", LastSeen: now, CreatedAt: now},
	} {
		if err := store.CreateAgent(item); err != nil {
			t.Fatal(err)
		}
	}
	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	tests := []struct {
		name    string
		agentID string
		body    string
		want    int
	}{
		{name: "invalid version", agentID: "agent-linux", body: `{"version":"v0.8.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`, want: http.StatusBadRequest},
		{name: "non-numeric version", agentID: "agent-linux", body: `{"version":"+0.8.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`, want: http.StatusBadRequest},
		{name: "invalid digest", agentID: "agent-linux", body: `{"version":"0.8.0","sha256":"bad"}`, want: http.StatusBadRequest},
		{name: "same version", agentID: "agent-linux", body: `{"version":"0.7.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`, want: http.StatusConflict},
		{name: "older version", agentID: "agent-linux", body: `{"version":"0.6.9","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`, want: http.StatusConflict},
		{name: "unsupported architecture", agentID: "agent-arm", body: `{"version":"0.8.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`, want: http.StatusBadRequest},
		{name: "updater bootstrap required", agentID: "agent-old", body: `{"version":"0.8.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`, want: http.StatusConflict},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+test.agentID+"/upgrade", strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer bootstrap-secret")
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body.String(), test.want)
			}
		})
	}
}
