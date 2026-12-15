package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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

func TestAgentTaskQueueRequiresAdminAndMtlSForDelivery(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "tasks.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err = store.CreateAgent(domain.Agent{
		ID: "agent-1", Name: "test-agent", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")

	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/tasks", strings.NewReader(`{"kind":"agent.ping"}`)))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("create without admin token status=%d", unauthorized.Code)
	}

	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/tasks", strings.NewReader(`{"kind":"agent.ping"}`))
	createReq.Header.Set("Authorization", "Bearer admin-secret")
	createRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(createRes, createReq)
	if createRes.Code != http.StatusCreated {
		t.Fatalf("create task status=%d body=%s", createRes.Code, createRes.Body.String())
	}

	agentCert := &x509.Certificate{Subject: pkix.Name{CommonName: "agent-1"}}
	agentTLS := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{agentCert},
		VerifiedChains:   [][]*x509.Certificate{{agentCert}},
	}
	pollReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/poll", strings.NewReader(`{}`))
	pollReq.Header.Set(security.AgentTaskSigningProtocolHeader, security.AgentTaskSigningProtocolVersion)
	pollReq.TLS = agentTLS
	pollRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(pollRes, pollReq)
	if pollRes.Code != http.StatusOK {
		t.Fatalf("poll task status=%d body=%s", pollRes.Code, pollRes.Body.String())
	}
	var pollBody struct {
		Tasks []struct {
			ID         string          `json:"id"`
			AgentID    string          `json:"agentId"`
			Kind       string          `json:"kind"`
			Payload    json.RawMessage `json:"payload"`
			CreatedAt  time.Time       `json:"createdAt"`
			Signature  string          `json:"signature"`
			LeaseToken string          `json:"leaseToken"`
		} `json:"tasks"`
	}
	if err = json.Unmarshal(pollRes.Body.Bytes(), &pollBody); err != nil {
		t.Fatal(err)
	}
	if len(pollBody.Tasks) != 1 || pollBody.Tasks[0].Kind != "agent.ping" || pollBody.Tasks[0].LeaseToken == "" {
		t.Fatalf("unexpected task delivery: %#v", pollBody.Tasks)
	}
	delivered := pollBody.Tasks[0]
	if delivered.AgentID != "agent-1" || !security.VerifyAgentTaskSignature(
		app.taskSigningPublicKey, delivered.ID, delivered.AgentID, delivered.Kind,
		delivered.Payload, delivered.CreatedAt, delivered.Signature,
	) {
		t.Fatalf("Agent task delivery signature did not verify: %#v", delivered)
	}

	completionBody := `{"leaseToken":"` + pollBody.Tasks[0].LeaseToken + `","status":"succeeded","result":{"ok":true}}`
	completeReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/"+pollBody.Tasks[0].ID+"/complete", strings.NewReader(completionBody))
	completeReq.TLS = agentTLS
	completeRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(completeRes, completeReq)
	if completeRes.Code != http.StatusOK {
		t.Fatalf("complete task status=%d body=%s", completeRes.Code, completeRes.Body.String())
	}
	retryCompletion := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/"+pollBody.Tasks[0].ID+"/complete", strings.NewReader(completionBody))
	retryCompletion.TLS = agentTLS
	retryCompletionRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(retryCompletionRes, retryCompletion)
	if retryCompletionRes.Code != http.StatusOK || !strings.Contains(retryCompletionRes.Body.String(), `"idempotent":true`) {
		t.Fatalf("repeat task completion status=%d body=%s", retryCompletionRes.Code, retryCompletionRes.Body.String())
	}
	audit, err := store.ListAuditLogs(20)
	if err != nil {
		t.Fatal(err)
	}
	wantAudit := map[string]struct {
		actor  string
		result string
	}{
		"agent.task.create":   {actor: "bootstrap-admin", result: "queued"},
		"agent.task.deliver":  {actor: "agent:agent-1", result: "leased"},
		"agent.task.complete": {actor: "agent:agent-1", result: "succeeded"},
	}
	for _, entry := range audit {
		expected, ok := wantAudit[entry.Action]
		if !ok || entry.Resource != delivered.ID {
			continue
		}
		if entry.Actor != expected.actor || entry.Result != expected.result {
			t.Errorf("unexpected %s audit metadata: actor=%q resource=%q result=%q", entry.Action, entry.Actor, entry.Resource, entry.Result)
		}
		delete(wantAudit, entry.Action)
	}
	if len(wantAudit) != 0 {
		t.Fatalf("Agent task lifecycle audit chain is incomplete for task %s: missing=%v logs=%#v", delivered.ID, wantAudit, audit)
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/agent-tasks", nil)
	listReq.Header.Set("Authorization", "Bearer admin-secret")
	listRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(listRes, listReq)
	if listRes.Code != http.StatusOK {
		t.Fatalf("list tasks status=%d body=%s", listRes.Code, listRes.Body.String())
	}
	var listBody struct {
		Items []domain.AgentTask `json:"items"`
	}
	if err = json.Unmarshal(listRes.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	if len(listBody.Items) != 1 || listBody.Items[0].Status != "succeeded" {
		t.Fatalf("unexpected listed tasks: %#v", listBody.Items)
	}
}

func TestLegacyAgentCannotClaimTasksBeforeSignatureUpgrade(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "legacy-agent.db"))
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
		ID: "agent-legacy", Name: "legacy-agent", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "queued-for-upgrade", AgentID: "agent-legacy", Kind: "agent.ping",
		Payload: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
	agentCert := &x509.Certificate{Subject: pkix.Name{CommonName: "agent-legacy"}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/poll", strings.NewReader(`{}`))
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{agentCert},
		VerifiedChains:   [][]*x509.Certificate{{agentCert}},
	}
	res := httptest.NewRecorder()
	app.Handler().ServeHTTP(res, req)
	if res.Code != http.StatusUpgradeRequired {
		t.Fatalf("legacy Agent poll status=%d body=%s", res.Code, res.Body.String())
	}
	items, err := store.ListAgentTasks(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Status != "queued" {
		t.Fatalf("legacy Agent claimed a task before upgrade: %#v", items)
	}
}

func TestServerRejectsTamperedStoredAgentTaskPayload(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "signed-task.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	createdAt := time.Now().UTC()
	task := domain.AgentTask{
		ID: "signed-task", AgentID: "agent-1", Kind: "nginx.deploy",
		Payload: json.RawMessage(`{"certificateId":"cert-1"}`), CreatedAt: createdAt,
	}
	task.Signature, err = security.SignAgentTask(app.taskSigningKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !app.verifyAgentTaskSignature(task) {
		t.Fatal("valid Agent task signature was rejected")
	}
	task.Payload = json.RawMessage(`{"certificateId":"cert-2"}`)
	if app.verifyAgentTaskSignature(task) {
		t.Fatal("tampered Agent task payload unexpectedly verified")
	}
	task.Payload = json.RawMessage(`{"certificateId":"cert-1"}`)
	task.AgentID = "agent-2"
	if app.verifyAgentTaskSignature(task) {
		t.Fatal("Agent task signature was accepted for a different Agent")
	}
}

func TestScopedOperatorCanCreateAgentTasksOnlyWithinAgentScope(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "scoped-agent-tasks.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	for _, item := range []domain.Agent{
		{ID: "agent-allowed", Name: "Allowed Agent", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
		{ID: "agent-outside", Name: "Outside Agent", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
	} {
		if err := store.CreateAgent(item); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "scoped-operator", Name: "Scoped Operator", Role: "operator",
		AgentIDs: []string{"agent-allowed"}, Scoped: true, CreatedAt: now,
	}, security.TokenHash("scoped-operator-secret")); err != nil {
		t.Fatal(err)
	}

	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	request := func(agentID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/tasks", strings.NewReader(`{"kind":"agent.ping"}`))
		req.Header.Set("Authorization", "Bearer scoped-operator-secret")
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}

	if res := request("agent-allowed"); res.Code != http.StatusCreated {
		t.Fatalf("in-scope Agent task creation status=%d body=%s", res.Code, res.Body.String())
	}
	if res := request("agent-outside"); res.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope Agent task creation status=%d body=%s", res.Code, res.Body.String())
	}
	if res := request("agent-unknown"); res.Code != http.StatusForbidden {
		t.Fatalf("unknown out-of-scope Agent task creation status=%d body=%s; want scope denial before resource lookup", res.Code, res.Body.String())
	}

	tasks, err := store.ListAgentTasks(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 1 || tasks[0].AgentID != "agent-allowed" {
		t.Fatalf("out-of-scope Agent task was created: %#v", tasks)
	}

	audit, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	denials := map[string]bool{}
	for _, item := range audit {
		if item.Action == "access.denied" && item.Result == "agent_scope_denied" {
			denials[item.Resource] = item.Actor == "operator:Scoped Operator"
		}
	}
	for _, resource := range []string{
		"/api/v1/agents/agent-outside/tasks",
		"/api/v1/agents/agent-unknown/tasks",
	} {
		if !denials[resource] {
			t.Errorf("missing scoped-access denial audit for %s", resource)
		}
	}
}

func TestRejectedAgentTaskCompletionLeaseIsAudited(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "rejected-completion.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateAgent(domain.Agent{
		ID: "agent-lease-audit", Name: "lease-audit", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "task-lease-audit", AgentID: "agent-lease-audit", Kind: "agent.ping",
		Payload: json.RawMessage("{}"), MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	agentTLS := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "agent-lease-audit"}}},
		VerifiedChains:   [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "agent-lease-audit"}}}},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/task-lease-audit/complete",
		strings.NewReader(`{"leaseToken":"invalid-lease-token","status":"failed"}`))
	req.TLS = agentTLS
	res := httptest.NewRecorder()
	app.Handler().ServeHTTP(res, req)
	if res.Code != http.StatusConflict {
		t.Fatalf("rejected task completion status=%d body=%s", res.Code, res.Body.String())
	}

	logs, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range logs {
		if item.Actor == "agent:agent-lease-audit" && item.Action == "agent.task.complete" &&
			item.Resource == "task-lease-audit" && item.Result == "lease_denied" {
			return
		}
	}
	t.Fatalf("rejected Agent task completion lease was not audited: %#v", logs)
}
