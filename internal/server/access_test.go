package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestRBACRestrictsPrivateKeyExportToBootstrapAdmin(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "access.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	for _, item := range []struct {
		id    string
		name  string
		role  string
		token string
	}{
		{id: "operator-1", name: "Operations", role: "operator", token: "operator-secret"},
		{id: "viewer-1", name: "Read only", role: "viewer", token: "viewer-secret"},
	} {
		accessToken := domain.AccessToken{
			ID:        item.id,
			Name:      item.name,
			Role:      item.role,
			CreatedAt: now,
		}
		if err := store.CreateAccessToken(accessToken, security.TokenHash(item.token)); err != nil {
			t.Fatal(err)
		}
	}

	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
	request := func(method, path, token string) int {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res.Code
	}

	if got := request(http.MethodGet, "/api/v1/domains", "viewer-secret"); got != http.StatusOK {
		t.Fatalf("viewer metadata read status=%d, want %d", got, http.StatusOK)
	}
	if got := request(http.MethodGet, "/api/v1/domains", "operator-secret"); got != http.StatusOK {
		t.Fatalf("operator metadata read status=%d, want %d", got, http.StatusOK)
	}
	if got := request(http.MethodPost, "/api/v1/domains", "viewer-secret"); got != http.StatusForbidden {
		t.Fatalf("viewer write status=%d, want %d", got, http.StatusForbidden)
	}

	downloadPath := "/api/v1/managed-certificates/missing/download"
	if got := request(http.MethodGet, downloadPath, ""); got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated private-key export status=%d, want %d", got, http.StatusUnauthorized)
	}
	for _, token := range []string{"operator-secret", "viewer-secret"} {
		if got := request(http.MethodGet, downloadPath, token); got != http.StatusForbidden {
			t.Errorf("non-admin private-key export with token %q status=%d, want %d", token, got, http.StatusForbidden)
		}
	}
	if got := request(http.MethodGet, downloadPath, "bootstrap-secret"); got != http.StatusServiceUnavailable {
		t.Fatalf("bootstrap admin should pass the owner gate before the uninitialized service check: status=%d, want %d", got, http.StatusServiceUnavailable)
	}

	if got := request(http.MethodGet, "/api/v1/access-tokens", "operator-secret"); got != http.StatusForbidden {
		t.Fatalf("operator access-token management status=%d, want %d", got, http.StatusForbidden)
	}
	if got := request(http.MethodGet, "/api/v1/access-tokens", "bootstrap-secret"); got != http.StatusOK {
		t.Fatalf("bootstrap admin access-token management status=%d, want %d", got, http.StatusOK)
	}
}


func TestSessionEndpointReportsAuthenticatedRole(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "session.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	for _, item := range []struct {
		id    string
		name  string
		role  string
		token string
	}{
		{id: "operator-session", name: "Operations", role: "operator", token: "operator-session-secret"},
		{id: "viewer-session", name: "Read only", role: "viewer", token: "viewer-session-secret"},
	} {
		if err := store.CreateAccessToken(domain.AccessToken{
			ID: item.id, Name: item.name, Role: item.role, CreatedAt: now,
		}, security.TokenHash(item.token)); err != nil {
			t.Fatal(err)
		}
	}

	app := New(store, "bootstrap-session-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
	for _, test := range []struct {
		token string
		want  string
	}{
		{token: "bootstrap-session-secret", want: "admin"},
		{token: "operator-session-secret", want: "operator"},
		{token: "viewer-session-secret", want: "viewer"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
		req.Header.Set("Authorization", "Bearer "+test.token)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("session request for %s status=%d body=%s", test.want, res.Code, res.Body.String())
		}
		var body struct {
			Role string `json:"role"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Role != test.want {
			t.Fatalf("session role=%q, want %q", body.Role, test.want)
		}
	}
}


func TestSensitiveReadRoutesRespectRoles(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "sensitive-reads.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, item := range []struct {
		id, name, role, token string
	}{
		{"operator-read", "Operations", "operator", "operator-read-secret"},
		{"viewer-read", "Read only", "viewer", "viewer-read-secret"},
	} {
		if err := store.CreateAccessToken(domain.AccessToken{
			ID: item.id, Name: item.name, Role: item.role, CreatedAt: now,
		}, security.TokenHash(item.token)); err != nil {
			t.Fatal(err)
		}
	}

	app := New(store, "bootstrap-read-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
	request := func(path, token string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res.Code
	}

	for _, test := range []struct {
		token string
		want  int
	}{
		{"viewer-read-secret", http.StatusForbidden},
		{"operator-read-secret", http.StatusServiceUnavailable},
		{"bootstrap-read-secret", http.StatusServiceUnavailable},
	} {
		if got := request("/api/v1/notifications/settings", test.token); got != test.want {
			t.Errorf("notification settings read for %q status=%d, want %d", test.token, got, test.want)
		}
	}
	for _, token := range []string{"viewer-read-secret", "operator-read-secret"} {
		if got := request("/api/v1/audit-logs", token); got != http.StatusForbidden {
			t.Errorf("audit log read for %q status=%d, want %d", token, got, http.StatusForbidden)
		}
	}
	if got := request("/api/v1/audit-logs", "bootstrap-read-secret"); got != http.StatusOK {
		t.Fatalf("bootstrap admin audit log read status=%d, want %d", got, http.StatusOK)
	}
}

func TestRecordAuditAttributesAuthenticatedActor(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "audit-actor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-audit-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")

	ctx := context.WithValue(context.Background(), accessIdentityKey{}, accessIdentity{
		ID: "operator-1", Name: "Night Shift", Role: "operator",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/tasks", nil).WithContext(ctx)
	app.recordAudit(req, "agent.task.create", "agent-1/agent.ping", "queued")

	logs, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("audit entry count=%d, want 1", len(logs))
	}
	if logs[0].Actor != "operator:Night Shift" {
		t.Fatalf("audit actor=%q, want %q", logs[0].Actor, "operator:Night Shift")
	}
	if logs[0].Action != "agent.task.create" || logs[0].Resource != "agent-1/agent.ping" || logs[0].Result != "queued" {
		t.Fatalf("unexpected audit entry: %+v", logs[0])
	}
}
