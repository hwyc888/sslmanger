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
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestRenewalPolicyAcceptsMultipleNginxAndIISTargets(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "renewal-policy.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	now := time.Now().UTC()
	for _, item := range []domain.Agent{
		{ID: "linux-1", Name: "nginx-01", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
		{ID: "windows-1", Name: "iis-01", OS: "windows", Arch: "amd64", LastSeen: now, CreatedAt: now},
	} {
		if err := store.CreateAgent(item); err != nil { t.Fatal(err) }
	}
	certPEM, keyPEM := makeNginxTestCertificate(t, "example.com")
	vault, err := security.NewVault(dir)
	if err != nil { t.Fatal(err) }
	service := acme.New(store, vault, 80)
	cert, err := service.Import(context.Background(), acme.ImportRequest{Domains: []string{"example.com"}, CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM)})
	if err != nil { t.Fatal(err) }
	cert.CA = "letsencrypt"
	cert.UpdatedAt = time.Now().UTC()
	if err := store.SaveManagedCertificate(cert); err != nil { t.Fatal(err) }
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	body := `{"enabled":true,"renewBeforeDays":30,"deploymentTargets":[
		{"kind":"nginx","agentId":"linux-1","serverName":"example.com","verifyAddress":"127.0.0.1","verifyPort":443},
		{"kind":"iis","agentId":"windows-1","siteName":"Default Web Site","serverName":"example.com","httpsPort":8443,"verifyAddress":"127.0.0.1","verifyPort":8443}
	]}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/managed-certificates/"+cert.ID+"/renewal-policy", strings.NewReader(body))
	req.SetPathValue("id", cert.ID)
	req.Header.Set("Authorization", "Bearer admin-secret")
	res := httptest.NewRecorder()
	app.Handler().ServeHTTP(res, req)
	if res.Code != http.StatusOK { t.Fatalf("save renewal policy status=%d body=%s", res.Code, res.Body.String()) }
	var policy domain.RenewalPolicy
	if err := json.Unmarshal(res.Body.Bytes(), &policy); err != nil { t.Fatal(err) }
	if !policy.Enabled || !policy.AutoDeploy || len(policy.DeploymentTargets) != 2 { t.Fatalf("expected enabled policy with two deployment targets: %#v", policy) }
	if policy.DeploymentTargets[0].Kind != "nginx" || policy.DeploymentTargets[1].Kind != "iis" || policy.DeploymentTargets[1].HTTPSPort != 8443 { t.Fatalf("unexpected normalized deployment targets: %#v", policy.DeploymentTargets) }
}

func TestRenewalDeploymentTargetsQueueIndependently(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "renewal-queue.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	now := time.Now().UTC()
	for _, item := range []domain.Agent{
		{ID: "linux-1", Name: "nginx-01", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
		{ID: "windows-1", Name: "iis-01", OS: "windows", Arch: "amd64", LastSeen: now, CreatedAt: now},
	} {
		if err := store.CreateAgent(item); err != nil { t.Fatal(err) }
	}
	certPEM, keyPEM := makeNginxTestCertificate(t, "example.com")
	vault, err := security.NewVault(dir)
	if err != nil { t.Fatal(err) }
	service := acme.New(store, vault, 80)
	cert, err := service.Import(context.Background(), acme.ImportRequest{Domains: []string{"example.com"}, CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM)})
	if err != nil { t.Fatal(err) }
	cert.CA = "letsencrypt"
	cert.UpdatedAt = time.Now().UTC()
	if err := store.SaveManagedCertificate(cert); err != nil { t.Fatal(err) }
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	results := app.queueRenewalDeploymentTargets(cert.ID, []domain.DeploymentTarget{
		{Kind: "nginx", AgentID: "linux-1", ServerName: "example.com", VerifyAddress: "127.0.0.1", VerifyPort: 443},
		{Kind: "iis", AgentID: "linux-1", SiteName: "Wrong OS", ServerName: "example.com", HTTPSPort: 443, VerifyAddress: "127.0.0.1", VerifyPort: 443},
		{Kind: "iis", AgentID: "windows-1", SiteName: "Default Web Site", ServerName: "example.com", HTTPSPort: 443, VerifyAddress: "127.0.0.1", VerifyPort: 443},
	})
	if len(results) != 3 || results[0].Status != "queued" || results[1].Status != "failed" || results[2].Status != "queued" { t.Fatalf("one invalid target must not block other targets: %#v", results) }
	tasks, err := store.ListAgentTasks(10)
	if err != nil { t.Fatal(err) }
	if len(tasks) != 2 { t.Fatalf("expected two independently queued tasks, got %d", len(tasks)) }
	for _, task := range tasks {
		if strings.Contains(string(task.Payload), "privateKeyPem") { t.Fatalf("deployment task must contain metadata only: %s", task.Payload) }
		requireAuditEvent(t, store, "automation", "deployment.auto_queue", task.ID, "queued")
	}
	requireAuditEvent(t, store, "automation", "deployment.auto_queue", cert.ID+"/linux-1/iis", "failed")
}

func TestDeploymentTaskFailureCreatesTargetSpecificNotification(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "deployment-notification.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	certPEM, keyPEM := makeNginxTestCertificate(t, "example.com")
	vault, err := security.NewVault(dir)
	if err != nil { t.Fatal(err) }
	service := acme.New(store, vault, 80)
	cert, err := service.Import(context.Background(), acme.ImportRequest{Domains: []string{"example.com"}, CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM)})
	if err != nil { t.Fatal(err) }
	notificationService := notifications.New(store, vault)
	if _, err := notificationService.SaveSettings(notifications.Update{Enabled: true, WebhookURL: "https://hooks.example.test/sslguard"}); err != nil { t.Fatal(err) }
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	app.SetNotificationService(notificationService)
	payload, _ := json.Marshal(map[string]string{"certificateId": cert.ID, "siteName": "Default Web Site", "serverName": "example.com"})
	app.notifyDeploymentTaskFailure(domain.AgentTask{ID: "task-iis-failed", AgentID: "windows-1", Kind: "iis.deploy", Payload: payload}, "served certificate fingerprint mismatch", time.Now().UTC())
	events, err := store.ListNotificationEvents(10)
	if err != nil { t.Fatal(err) }
	if len(events) != 1 || events[0].EventType != "auto_deploy_failed" { t.Fatalf("expected one target-specific deployment failure event: %#v", events) }
	var event notifications.Event
	if err := json.Unmarshal(events[0].Payload, &event); err != nil { t.Fatal(err) }
	if !strings.Contains(event.Message, "Default Web Site") || !strings.Contains(event.Message, "task-iis-failed") { t.Fatalf("notification should identify the failed IIS target and task: %s", event.Message) }
}
