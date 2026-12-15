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

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestDeploymentHistoryAndRetryEndpoint(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "deployment-history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateAgent(domain.Agent{
		ID: "linux-agent", Name: "nginx-01", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := makeNginxTestCertificate(t, "example.com")
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	certificateService := acme.New(store, vault, 80)
	cert, err := certificateService.Import(context.Background(), acme.ImportRequest{
		Domains: []string{"example.com"}, CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	app.SetACMEService(certificateService)
	original, err := app.queueNginxDeploymentTask("linux-agent", nginxDeploymentRequest{
		CertificateID: cert.ID, ServerName: "example.com", VerifyAddress: "127.0.0.1", VerifyPort: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimAgentTasks("linux-agent", now, time.Minute, 5)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim deployment: tasks=%#v err=%v", claimed, err)
	}
	ok, err := store.CompleteAgentTask("linux-agent", original.ID, claimed[0].LeaseToken,
		"failed", json.RawMessage(`{"tlsVerified":false}`), "served certificate fingerprint mismatch", now.Add(10*time.Second))
	if err != nil || !ok {
		t.Fatalf("complete original as failed: ok=%v err=%v", ok, err)
	}

	retryReq := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/"+original.ID+"/retry", strings.NewReader("{}"))
	retryReq.Header.Set("Authorization", "Bearer admin-secret")
	retryRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(retryRes, retryReq)
	if retryRes.Code != http.StatusAccepted {
		t.Fatalf("retry deployment status=%d body=%s", retryRes.Code, retryRes.Body.String())
	}
	var retryBody struct {
		Task domain.AgentTask `json:"task"`
	}
	if err := json.Unmarshal(retryRes.Body.Bytes(), &retryBody); err != nil {
		t.Fatal(err)
	}
	if retryBody.Task.Status != "queued" || retryBody.Task.RetryOf != original.ID || retryBody.Task.Kind != "nginx.deploy" {
		t.Fatalf("unexpected retry task: %#v", retryBody.Task)
	}
	requireAuditEvent(t, store, "bootstrap-admin", "deployment.retry", retryBody.Task.ID, "queued_from:"+original.ID)

	duplicateReq := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/"+original.ID+"/retry", strings.NewReader("{}"))
	duplicateReq.Header.Set("Authorization", "Bearer admin-secret")
	duplicateRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(duplicateRes, duplicateReq)
	if duplicateRes.Code != http.StatusConflict {
		t.Fatalf("duplicate retry should conflict, status=%d body=%s", duplicateRes.Code, duplicateRes.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/deployments?limit=20", nil)
	listReq.Header.Set("Authorization", "Bearer admin-secret")
	listRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(listRes, listReq)
	if listRes.Code != http.StatusOK {
		t.Fatalf("deployment history status=%d body=%s", listRes.Code, listRes.Body.String())
	}
	var history struct {
		Items []domain.AgentTask `json:"items"`
		Summary map[string]int `json:"summary"`
	}
	if err := json.Unmarshal(listRes.Body.Bytes(), &history); err != nil {
		t.Fatal(err)
	}
	if len(history.Items) != 2 || history.Summary["total"] != 2 ||
		history.Summary["failed"] != 1 || history.Summary["queued"] != 1 {
		t.Fatalf("unexpected deployment history summary: %#v", history)
	}
}
