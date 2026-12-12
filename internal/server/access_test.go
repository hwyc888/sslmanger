package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	acmesvc "github.com/hwyc888/sslmanger/internal/acme"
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
	if got := request("/api/v1/notifications/events", "viewer-read-secret"); got != http.StatusForbidden {
		t.Errorf("viewer notification event read status=%d, want %d", got, http.StatusForbidden)
	}
	if got := request("/api/v1/notifications/events", "operator-read-secret"); got != http.StatusOK {
		t.Errorf("operator notification event read status=%d, want %d", got, http.StatusOK)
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

func TestAuditLogsCaptureAdminAndOperatorActionsWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "audit-http.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.CreateAgent(domain.Agent{
		ID: "agent-audit", Name: "Audit Agent", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		id, name, role, token string
	}{
		{"operator-audit", "Operations", "operator", "operator-audit-secret"},
		{"viewer-audit", "Read only", "viewer", "viewer-audit-secret"},
	} {
		if err := store.CreateAccessToken(domain.AccessToken{
			ID: item.id, Name: item.name, Role: item.role, CreatedAt: now,
		}, security.TokenHash(item.token)); err != nil {
			t.Fatal(err)
		}
	}

	app := New(store, "bootstrap-audit-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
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

	task := request(http.MethodPost, "/api/v1/agents/agent-audit/tasks", "operator-audit-secret", `{"kind":"agent.ping"}`)
	if task.Code != http.StatusCreated {
		t.Fatalf("operator create task status=%d body=%s", task.Code, task.Body.String())
	}
	if denied := request(http.MethodPost, "/api/v1/agents/agent-audit/tasks", "viewer-audit-secret", `{"kind":"agent.ping"}`); denied.Code != http.StatusForbidden {
		t.Fatalf("viewer create task status=%d, want %d", denied.Code, http.StatusForbidden)
	}
	if denied := request(http.MethodGet, "/api/v1/managed-certificates/cert-audit/download", "operator-audit-secret", ""); denied.Code != http.StatusForbidden {
		t.Fatalf("operator private-key export status=%d, want %d", denied.Code, http.StatusForbidden)
	}
	if denied := request(http.MethodGet, "/api/v1/audit-logs", "operator-audit-secret", ""); denied.Code != http.StatusForbidden {
		t.Fatalf("operator audit read status=%d, want %d", denied.Code, http.StatusForbidden)
	}

	createdToken := request(http.MethodPost, "/api/v1/access-tokens", "bootstrap-audit-secret", `{"name":"Temporary Viewer","role":"viewer","expiresInDays":90}`)
	if createdToken.Code != http.StatusCreated {
		t.Fatalf("bootstrap create access token status=%d body=%s", createdToken.Code, createdToken.Body.String())
	}
	var accessTokenResponse struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(createdToken.Body.Bytes(), &accessTokenResponse); err != nil {
		t.Fatal(err)
	}
	if accessTokenResponse.Token == "" {
		t.Fatal("created access token was not returned")
	}

	enrollment := request(http.MethodPost, "/api/v1/agent/enrollment-tokens", "bootstrap-audit-secret", "{}")
	if enrollment.Code != http.StatusCreated {
		t.Fatalf("bootstrap create enrollment token status=%d body=%s", enrollment.Code, enrollment.Body.String())
	}
	var enrollmentResponse struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(enrollment.Body.Bytes(), &enrollmentResponse); err != nil {
		t.Fatal(err)
	}
	if enrollmentResponse.Token == "" {
		t.Fatal("created enrollment token was not returned")
	}

	auditResponse := request(http.MethodGet, "/api/v1/audit-logs", "bootstrap-audit-secret", "")
	if auditResponse.Code != http.StatusOK {
		t.Fatalf("bootstrap audit read status=%d body=%s", auditResponse.Code, auditResponse.Body.String())
	}
	var auditBody struct {
		Items []storage.AuditEntry `json:"items"`
	}
	if err := json.Unmarshal(auditResponse.Body.Bytes(), &auditBody); err != nil {
		t.Fatal(err)
	}

	contains := func(actor, action, resource, result string) bool {
		t.Helper()
		for _, item := range auditBody.Items {
			if item.Actor == actor && item.Action == action && item.Resource == resource && item.Result == result {
				return true
			}
		}
		return false
	}
	for _, expected := range []struct{ actor, action, resource, result string }{
		{"operator:Operations", "agent.task.create", "agent-audit/agent.ping", "queued"},
		{"viewer:Read only", "access.denied", "/api/v1/agents/agent-audit/tasks", "viewer_read_only"},
		{"operator:Operations", "access.denied", "/api/v1/managed-certificates/cert-audit/download", "bootstrap_admin_required"},
		{"operator:Operations", "access.denied", "/api/v1/audit-logs", "bootstrap_admin_required"},
		{"bootstrap-admin", "access_token.create", "", "viewer"},
		{"bootstrap-admin", "agent.enrollment_token.create", "", "success"},
	} {
		if expected.resource == "" {
			found := false
			for _, item := range auditBody.Items {
				if item.Actor == expected.actor && item.Action == expected.action && item.Result == expected.result {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("missing audit event actor=%q action=%q result=%q", expected.actor, expected.action, expected.result)
			}
		} else if !contains(expected.actor, expected.action, expected.resource, expected.result) {
			t.Errorf("missing audit event actor=%q action=%q resource=%q result=%q", expected.actor, expected.action, expected.resource, expected.result)
		}
	}

	auditJSON, err := json.Marshal(auditBody.Items)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"operator-audit-secret", "viewer-audit-secret", accessTokenResponse.Token, enrollmentResponse.Token,
	} {
		if strings.Contains(string(auditJSON), secret) {
			t.Errorf("audit log contains a credential")
		}
	}
}

func TestScopedOperatorDeploymentAuthorization(t *testing.T) {
	tests := []struct {
		name string
		identity accessIdentity
		agentID string
		certificateID string
		want bool
	}{
		{"matching resources", accessIdentity{Role: "operator", Scoped: true, AgentIDs: []string{"agent-a"}, CertificateIDs: []string{"cert-a"}}, "agent-a", "cert-a", true},
		{"wrong agent", accessIdentity{Role: "operator", Scoped: true, AgentIDs: []string{"agent-a"}, CertificateIDs: []string{"cert-a"}}, "agent-b", "cert-a", false},
		{"wrong certificate", accessIdentity{Role: "operator", Scoped: true, AgentIDs: []string{"agent-a"}, CertificateIDs: []string{"cert-a"}}, "agent-a", "cert-b", false},
		{"both dimensions enforced", accessIdentity{Role: "operator", Scoped: true, AgentIDs: []string{"agent-a"}, CertificateIDs: []string{"cert-a"}}, "agent-b", "cert-b", false},
		{"only Agent scoped", accessIdentity{Role: "operator", Scoped: true, AgentIDs: []string{"agent-a"}}, "agent-a", "cert-any", true},
		{"only certificate scoped", accessIdentity{Role: "operator", Scoped: true, CertificateIDs: []string{"cert-a"}}, "agent-any", "cert-a", true},
		{"legacy global operator", accessIdentity{Role: "operator"}, "agent-any", "cert-any", true},
		{"bootstrap administrator", accessIdentity{Role: "admin", Scoped: true, AgentIDs: []string{"agent-a"}, CertificateIDs: []string{"cert-a"}}, "agent-any", "cert-any", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := accessScopeAllows(test.identity, test.agentID, test.certificateID); got != test.want {
				t.Fatalf("accessScopeAllows()=%v, want %v", got, test.want)
			}
		})
	}
}

func TestScopedDeploymentDenialIsAudited(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "scoped-denial.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	app := New(store, "bootstrap-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	ctx := context.WithValue(context.Background(), accessIdentityKey{}, accessIdentity{
		ID: "operator-1", Name: "Scoped Ops", Role: "operator", Scoped: true, AgentIDs: []string{"agent-a"}, CertificateIDs: []string{"cert-a"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-b/deployments/nginx", nil).WithContext(ctx)
	res := httptest.NewRecorder()
	allowed := app.requireDeploymentScope(res, req, "agent-b", "cert-a")
	if allowed || res.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope deployment allowed=%v status=%d", allowed, res.Code)
	}
	logs, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Action != "access.denied" || logs[0].Result != "deployment_scope_denied" {
		t.Fatalf("scope denial was not audited: %#v", logs)
	}
}

func TestScopedOperatorCannotRetryDeploymentOutsideAgentScope(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "scoped-retry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	for _, item := range []domain.Agent{
		{ID: "allowed-agent", Name: "Allowed", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
		{ID: "other-agent", Name: "Other", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
	} {
		if err := store.CreateAgent(item); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "scoped-operator", Name: "Scoped Operator", Role: "operator",
		AgentIDs: []string{"allowed-agent"}, CertificateIDs: []string{"cert-a"}, Scoped: true, CreatedAt: now,
	}, security.TokenHash("scoped-operator-secret")); err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(`{"certificateId":"cert-a","serverName":"example.com","verifyAddress":"127.0.0.1","verifyPort":443}`)
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "outside-task", AgentID: "other-agent", Kind: "nginx.deploy",
		Payload: payload, MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimAgentTasks("other-agent", now, time.Minute, 5)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim task: tasks=%#v err=%v", claimed, err)
	}
	ok, err := store.CompleteAgentTask("other-agent", "outside-task", claimed[0].LeaseToken,
		"failed", nil, "deployment failed", now.Add(time.Second))
	if err != nil || !ok {
		t.Fatalf("mark task failed: ok=%v err=%v", ok, err)
	}
	app := New(store, "bootstrap-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/outside-task/retry", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer scoped-operator-secret")
	res := httptest.NewRecorder()
	app.Handler().ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope retry status=%d body=%s", res.Code, res.Body.String())
	}
	logs, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) == 0 || logs[0].Action != "access.denied" || logs[0].Result != "deployment_scope_denied" {
		t.Fatalf("scoped retry denial was not audited: %#v", logs)
	}
}

func TestScopedOperatorReadsOnlyAssignedCertificatesAgentsAndDeploymentHistory(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "scoped-reads.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	now := time.Now().UTC()
	for _, item := range []domain.Agent{
		{ID: "agent-a", Name: "Agent A", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
		{ID: "agent-b", Name: "Agent B", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
	} {
		if err := store.CreateAgent(item); err != nil { t.Fatal(err) }
	}
	certPEM, keyPEM := makeNginxTestCertificate(t, "allowed.example.com")
	otherCertPEM, otherKeyPEM := makeNginxTestCertificate(t, "other.example.com")
	vault, err := security.NewVault(dir)
	if err != nil { t.Fatal(err) }
	certificateService := acmesvc.New(store, vault, 80)
	allowedCert, err := certificateService.Import(context.Background(), acmesvc.ImportRequest{
		Domains: []string{"allowed.example.com"}, CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM),
	})
	if err != nil { t.Fatal(err) }
	otherCert, err := certificateService.Import(context.Background(), acmesvc.ImportRequest{
		Domains: []string{"other.example.com"}, CertificatePEM: string(otherCertPEM), PrivateKeyPEM: string(otherKeyPEM),
	})
	if err != nil { t.Fatal(err) }
	if err := store.SaveRenewalPolicy(domain.RenewalPolicy{
		CertificateID: allowedCert.ID, Enabled: true, RenewBeforeDays: 30, AutoDeploy: true, UpdatedAt: now,
		DeploymentTargets: []domain.DeploymentTarget{
			{Kind: "nginx", AgentID: "agent-a", ServerName: "allowed.example.com", HTTPSPort: 443, VerifyAddress: "127.0.0.1", VerifyPort: 443},
			{Kind: "nginx", AgentID: "agent-b", ServerName: "allowed.example.com", HTTPSPort: 443, VerifyAddress: "127.0.0.1", VerifyPort: 443},
		},
	}); err != nil { t.Fatal(err) }
	if err := store.SaveRenewalPolicy(domain.RenewalPolicy{CertificateID: otherCert.ID, Enabled: false, RenewBeforeDays: 30, UpdatedAt: now}); err != nil { t.Fatal(err) }
	for _, item := range []domain.AgentTask{
		{ID: "task-allowed", AgentID: "agent-a", Kind: "nginx.deploy", Payload: json.RawMessage(`{"certificateId":"`+allowedCert.ID+`","serverName":"allowed.example.com"}`), Status: "queued", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now},
		{ID: "task-other-agent", AgentID: "agent-b", Kind: "nginx.deploy", Payload: json.RawMessage(`{"certificateId":"`+allowedCert.ID+`","serverName":"allowed.example.com"}`), Status: "queued", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now},
		{ID: "task-other-cert", AgentID: "agent-a", Kind: "nginx.deploy", Payload: json.RawMessage(`{"certificateId":"`+otherCert.ID+`","serverName":"other.example.com"}`), Status: "queued", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now},
	} {
		if err := store.CreateAgentTask(item); err != nil { t.Fatal(err) }
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "scoped-reader", Name: "Scoped Operator", Role: "operator",
		AgentIDs: []string{"agent-a"}, CertificateIDs: []string{allowedCert.ID}, Scoped: true, CreatedAt: now,
	}, security.TokenHash("scoped-reader-secret")); err != nil { t.Fatal(err) }
	app := New(store, "bootstrap-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	app.SetACMEService(certificateService)
	request := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer scoped-reader-secret")
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}
	var certs struct { Items []domain.ManagedCertificate `json:"items"` }
	res := request("/api/v1/managed-certificates")
	if res.Code != http.StatusOK { t.Fatalf("managed cert list status=%d body=%s", res.Code, res.Body.String()) }
	if err := json.Unmarshal(res.Body.Bytes(), &certs); err != nil { t.Fatal(err) }
	if len(certs.Items) != 1 || certs.Items[0].ID != allowedCert.ID { t.Fatalf("managed certificates leaked outside scope: %#v", certs.Items) }
	if res := request("/api/v1/managed-certificates/"+otherCert.ID); res.Code != http.StatusForbidden { t.Fatalf("out-of-scope certificate detail status=%d body=%s", res.Code, res.Body.String()) }
	if res := request("/api/v1/managed-certificates/"+otherCert.ID+"/versions"); res.Code != http.StatusForbidden { t.Fatalf("out-of-scope certificate versions status=%d body=%s", res.Code, res.Body.String()) }
	var agents struct { Items []domain.Agent `json:"items"` }
	res = request("/api/v1/agents")
	if res.Code != http.StatusOK { t.Fatalf("Agent list status=%d body=%s", res.Code, res.Body.String()) }
	if err := json.Unmarshal(res.Body.Bytes(), &agents); err != nil { t.Fatal(err) }
	if len(agents.Items) != 1 || agents.Items[0].ID != "agent-a" { t.Fatalf("Agents leaked outside scope: %#v", agents.Items) }
	var policies struct { Items []domain.RenewalPolicy `json:"items"` }
	res = request("/api/v1/renewal-policies")
	if res.Code != http.StatusOK { t.Fatalf("renewal policy list status=%d body=%s", res.Code, res.Body.String()) }
	if err := json.Unmarshal(res.Body.Bytes(), &policies); err != nil { t.Fatal(err) }
	if len(policies.Items) != 1 || policies.Items[0].CertificateID != allowedCert.ID { t.Fatalf("renewal policies leaked outside scope: %#v", policies.Items) }
	if len(policies.Items[0].DeploymentTargets) != 1 || policies.Items[0].DeploymentTargets[0].AgentID != "agent-a" {
		t.Fatalf("renewal policy leaked targets outside Agent scope: %#v", policies.Items[0].DeploymentTargets)
	}
	var deployments struct { Items []domain.AgentTask `json:"items"` }
	res = request("/api/v1/deployments")
	if res.Code != http.StatusOK { t.Fatalf("deployment list status=%d body=%s", res.Code, res.Body.String()) }
	if err := json.Unmarshal(res.Body.Bytes(), &deployments); err != nil { t.Fatal(err) }
	if len(deployments.Items) != 1 || deployments.Items[0].ID != "task-allowed" { t.Fatalf("deployment history leaked outside scope: %#v", deployments.Items) }
	var tasks struct { Items []domain.AgentTask `json:"items"` }
	res = request("/api/v1/agent-tasks")
	if res.Code != http.StatusOK { t.Fatalf("Agent task list status=%d body=%s", res.Code, res.Body.String()) }
	if err := json.Unmarshal(res.Body.Bytes(), &tasks); err != nil { t.Fatal(err) }
	if len(tasks.Items) != 1 || tasks.Items[0].ID != "task-allowed" { t.Fatalf("Agent tasks leaked outside scope: %#v", tasks.Items) }
	for _, test := range []struct { method, path, body string }{
		{http.MethodPut, "/api/v1/managed-certificates/"+otherCert.ID+"/renewal-policy", `{"enabled":false,"renewBeforeDays":30}`},
		{http.MethodPost, "/api/v1/managed-certificates/"+otherCert.ID+"/renew", "{}"},
		{http.MethodPost, "/api/v1/domains", `{"hostname":"unassigned.example.com","port":443}`},
		{http.MethodPost, "/api/v1/domains/domain-unassigned/probe", "{}"},
		{http.MethodPost, "/api/v1/acme/issue", `{"domains":["unassigned.example.com"]}`},
		{http.MethodPost, "/api/v1/managed-certificates/import", "{}"},
	} {
		req := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
		req.Header.Set("Authorization", "Bearer scoped-reader-secret")
		resp := httptest.NewRecorder()
		app.Handler().ServeHTTP(resp, req)
		if resp.Code != http.StatusForbidden {
			t.Errorf("%s %s should be forbidden to scoped Operator, status=%d body=%s", test.method, test.path, resp.Code, resp.Body.String())
		}
	}
}
