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
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestSecurityAcceptanceRejectsExpiredRevokedAndInvalidTokens(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "token-lifecycle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	expiredAt := now.Add(-time.Minute)
	for _, item := range []struct {
		id, name, token string
		expiresAt       *time.Time
	}{
		{id: "expired-token", name: "Expired", token: "expired-secret", expiresAt: &expiredAt},
		{id: "revoked-token", name: "Revoked", token: "revoked-secret"},
		{id: "active-token", name: "Active", token: "active-secret"},
	} {
		if err := store.CreateAccessToken(domain.AccessToken{
			ID: item.id, Name: item.name, Role: "operator", CreatedAt: now.Add(-time.Hour), ExpiresAt: item.expiresAt,
		}, security.TokenHash(item.token)); err != nil {
			t.Fatal(err)
		}
	}
	if updated, err := store.RevokeAccessToken("revoked-token", now); err != nil || !updated {
		t.Fatalf("revoke token: updated=%v err=%v", updated, err)
	}

	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	request := func(token string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res.Code
	}
	for _, test := range []struct {
		token string
		want  int
	}{
		{token: "invalid-secret", want: http.StatusUnauthorized},
		{token: "expired-secret", want: http.StatusUnauthorized},
		{token: "revoked-secret", want: http.StatusUnauthorized},
		{token: "active-secret", want: http.StatusOK},
		{token: "bootstrap-secret", want: http.StatusOK},
	} {
		if got := request(test.token); got != test.want {
			t.Errorf("token %q status=%d, want %d", test.token, got, test.want)
		}
	}
}

func TestSecurityAcceptanceBootstrapAdminOwnsControlPlaneRoutes(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "control-plane.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	for _, item := range []struct{ id, name, role, token string }{
		{id: "operator-token", name: "Operator", role: "operator", token: "operator-secret"},
		{id: "viewer-token", name: "Viewer", role: "viewer", token: "viewer-secret"},
		{id: "target-token", name: "Target", role: "viewer", token: "target-secret"},
	} {
		if err := store.CreateAccessToken(domain.AccessToken{
			ID: item.id, Name: item.name, Role: item.role, CreatedAt: now,
		}, security.TokenHash(item.token)); err != nil {
			t.Fatal(err)
		}
	}

	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}
	createBody := "{\"name\":\"Created by admin\",\"role\":\"viewer\",\"expiresInDays\":30}"
	for _, token := range []string{"operator-secret", "viewer-secret"} {
		for _, test := range []struct{ method, path, body string }{
			{http.MethodGet, "/api/v1/access-tokens", ""},
			{http.MethodPost, "/api/v1/access-tokens", createBody},
			{http.MethodDelete, "/api/v1/access-tokens/target-token", ""},
			{http.MethodGet, "/api/v1/audit-logs", ""},
			{http.MethodGet, "/api/v1/managed-certificates/missing/download", ""},
		} {
			if res := request(test.method, test.path, token, test.body); res.Code != http.StatusForbidden {
				t.Errorf("%s %s for %s status=%d, want %d body=%s", test.method, test.path, token, res.Code, http.StatusForbidden, res.Body.String())
			}
		}
	}

	if res := request(http.MethodGet, "/api/v1/access-tokens", "bootstrap-secret", ""); res.Code != http.StatusOK {
		t.Fatalf("admin list tokens status=%d body=%s", res.Code, res.Body.String())
	}
	created := request(http.MethodPost, "/api/v1/access-tokens", "bootstrap-secret", createBody)
	if created.Code != http.StatusCreated {
		t.Fatalf("admin create token status=%d body=%s", created.Code, created.Body.String())
	}
	var createdBody struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil {
		t.Fatal(err)
	}
	if createdBody.Token == "" {
		t.Fatal("admin token creation did not return the one-time raw token")
	}
	listed := request(http.MethodGet, "/api/v1/access-tokens", "bootstrap-secret", "")
	if listed.Code != http.StatusOK {
		t.Fatalf("admin list tokens after create status=%d body=%s", listed.Code, listed.Body.String())
	}
	if strings.Contains(listed.Body.String(), createdBody.Token) || strings.Contains(listed.Body.String(), security.TokenHash(createdBody.Token)) {
		t.Fatal("access-token list exposed a raw token or token hash")
	}
	if res := request(http.MethodDelete, "/api/v1/access-tokens/target-token", "bootstrap-secret", ""); res.Code != http.StatusOK {
		t.Fatalf("admin revoke token status=%d body=%s", res.Code, res.Body.String())
	}
	if res := request(http.MethodGet, "/api/v1/audit-logs", "bootstrap-secret", ""); res.Code != http.StatusOK {
		t.Fatalf("admin audit read status=%d body=%s", res.Code, res.Body.String())
	}
	if res := request(http.MethodGet, "/api/v1/managed-certificates/missing/download", "bootstrap-secret", ""); res.Code != http.StatusServiceUnavailable {
		t.Fatalf("admin private-key route should pass owner gate before service availability check: status=%d body=%s", res.Code, res.Body.String())
	}
}

func TestSecurityAcceptanceViewerWritesAreDeniedAndAudited(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "viewer-writes.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "viewer-readonly", Name: "Read Only", Role: "viewer", CreatedAt: time.Now().UTC(),
	}, security.TokenHash("viewer-secret")); err != nil {
		t.Fatal(err)
	}

	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer viewer-secret")
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}
	if res := request(http.MethodGet, "/api/v1/domains", ""); res.Code != http.StatusOK {
		t.Fatalf("viewer read status=%d body=%s", res.Code, res.Body.String())
	}
	for _, test := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/domains"},
		{http.MethodPut, "/api/v1/notifications/settings"},
		{http.MethodDelete, "/api/v1/access-tokens/missing"},
		{http.MethodPost, "/api/v1/notifications/test"},
	} {
		if res := request(test.method, test.path, "{}"); res.Code != http.StatusForbidden {
			t.Errorf("viewer write %s %s status=%d, want %d body=%s", test.method, test.path, res.Code, http.StatusForbidden, res.Body.String())
		}
	}
	logs, err := store.ListAuditLogs(100)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(logs)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(encoded), "viewer_read_only"); got != 4 {
		t.Fatalf("viewer write denials in audit log=%d, want 4; logs=%s", got, encoded)
	}
	if strings.Contains(string(encoded), "viewer-secret") {
		t.Fatal("audit log exposed the raw viewer token")
	}
}

func TestSecurityAcceptanceHeadersOnAuthorizedAndUnauthorizedResponses(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "security-headers.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")

	for _, test := range []struct {
		path  string
		token string
		want  int
	}{
		{path: "/healthz", want: http.StatusOK},
		{path: "/api/v1/domains", want: http.StatusUnauthorized},
		{path: "/api/v1/domains", token: "bootstrap-secret", want: http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, test.path, nil)
		if test.token != "" {
			req.Header.Set("Authorization", "Bearer "+test.token)
		}
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		if res.Code != test.want {
			t.Fatalf("%s status=%d, want %d body=%s", test.path, res.Code, test.want, res.Body.String())
		}
		for key, want := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"Referrer-Policy":        "no-referrer",
			"X-Frame-Options":        "DENY",
			"Cache-Control":          "no-store",
		} {
			if got := res.Header().Get(key); got != want {
				t.Errorf("%s header=%q, want %q on %s", key, got, want, test.path)
			}
		}
	}
}
 
func TestSecurityAcceptanceSensitiveAdministrativeReadsAreAudited(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "admin-reads.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "operator-read", Name: "Ops", Role: "operator", CreatedAt: time.Now().UTC(),
	}, security.TokenHash("operator-secret")); err != nil {
		t.Fatal(err)
	}

	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	app.SetNotificationService(notifications.New(store, nil))
	request := func(path, token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}

	for _, path := range []string{
		"/api/v1/access-tokens",
		"/api/v1/approvals",
		"/api/v1/audit-logs",
	} {
		if res := request(path, "bootstrap-secret"); res.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, res.Code, res.Body.String())
		}
	}
	if res := request("/api/v1/notifications/settings", "operator-secret"); res.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/notifications/settings status=%d body=%s", res.Code, res.Body.String())
	}

	logs, err := store.ListAuditLogs(100)
	if err != nil {
		t.Fatal(err)
	}
	type expectedEntry struct {
		actor    string
		resource string
	}
	want := map[string]expectedEntry{
		"access_token.list":          {actor: "bootstrap-admin", resource: "access-tokens"},
		"approval.list":              {actor: "bootstrap-admin", resource: "approvals"},
		"notification.settings.read": {actor: "operator:Ops", resource: "notification-settings"},
		"audit_log.read":             {actor: "bootstrap-admin", resource: "audit-logs"},
	}
	for _, item := range logs {
		expected, ok := want[item.Action]
		if !ok {
			continue
		}
		if item.Actor != expected.actor || item.Resource != expected.resource || item.Result != "success" {
			t.Errorf("unexpected audit entry for %s: actor=%q resource=%q result=%q", item.Action, item.Actor, item.Resource, item.Result)
		}
		delete(want, item.Action)
	}
	if len(want) != 0 {
		t.Fatalf("missing sensitive-read audit events: %v", want)
	}
	encoded, err := json.Marshal(logs)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"bootstrap-secret", "operator-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("administrative read audit records exposed a bearer token: %s", secret)
		}
	}
}
