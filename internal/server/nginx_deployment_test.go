package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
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

func TestNginxDeploymentTaskDeliversCertificateOnlyToLeasedMTLSAgent(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	for _, item := range []domain.Agent{
		{ID: "agent-linux", Name: "nginx-01", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
		{ID: "agent-windows", Name: "win-01", OS: "windows", Arch: "amd64", LastSeen: now, CreatedAt: now},
	} {
		if err = store.CreateAgent(item); err != nil {
			t.Fatal(err)
		}
	}

	certPEM, keyPEM := makeNginxTestCertificate(t, "example.com")
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	certificateService := acmesvc.New(store, vault, 80)
	managed, err := certificateService.Import(context.Background(), acmesvc.ImportRequest{
		Domains: []string{"example.com"}, CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}

	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	app.SetACMEService(certificateService)

	windowsReq := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-windows/deployments/nginx", strings.NewReader(
		"{\"certificateId\":\""+managed.ID+"\",\"serverName\":\"example.com\"}",
	))
	windowsReq.Header.Set("Authorization", "Bearer admin-secret")
	windowsRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(windowsRes, windowsReq)
	if windowsRes.Code != http.StatusBadRequest {
		t.Fatalf("Windows Agent should be rejected, status=%d body=%s", windowsRes.Code, windowsRes.Body.String())
	}

	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-linux/deployments/nginx", strings.NewReader(
		"{\"certificateId\":\""+managed.ID+"\",\"serverName\":\"example.com\",\"verifyAddress\":\"127.0.0.1\",\"verifyPort\":443}",
	))
	createReq.Header.Set("Authorization", "Bearer admin-secret")
	createRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(createRes, createReq)
	if createRes.Code != http.StatusAccepted {
		t.Fatalf("create deployment status=%d body=%s", createRes.Code, createRes.Body.String())
	}

	var created struct {
		Task domain.AgentTask `json:"task"`
	}
	if err = json.Unmarshal(createRes.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Task.Kind != "nginx.deploy" || strings.Contains(string(created.Task.Payload), "privateKeyPem") {
		t.Fatalf("deployment queue must contain metadata only: %#v", created.Task)
	}
	requireAuditEvent(t, store, "bootstrap-admin", "nginx.deploy", created.Task.ID, "queued")

	agentCert := &x509.Certificate{Subject: pkix.Name{CommonName: "agent-linux"}}
	agentTLS := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{agentCert},
		VerifiedChains: [][]*x509.Certificate{{agentCert}},
	}
	pollReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/poll", strings.NewReader("{}"))
	pollReq.Header.Set(security.AgentTaskSigningProtocolHeader, security.AgentTaskSigningProtocolVersion)
	pollReq.TLS = agentTLS
	pollRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(pollRes, pollReq)
	if pollRes.Code != http.StatusOK {
		t.Fatalf("poll task status=%d body=%s", pollRes.Code, pollRes.Body.String())
	}
	var polled struct {
		Tasks []struct {
			ID string `json:"id"`
			Kind string `json:"kind"`
			LeaseToken string `json:"leaseToken"`
			Payload json.RawMessage `json:"payload"`
		} `json:"tasks"`
	}
	if err = json.Unmarshal(pollRes.Body.Bytes(), &polled); err != nil {
		t.Fatal(err)
	}
	if len(polled.Tasks) != 1 || polled.Tasks[0].ID != created.Task.ID || polled.Tasks[0].Kind != "nginx.deploy" || polled.Tasks[0].LeaseToken == "" {
		t.Fatalf("unexpected deployment task delivery: %#v", polled.Tasks)
	}

	wrongLeaseReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/"+created.Task.ID+"/certificate", strings.NewReader("{\"leaseToken\":\"wrong\"}"))
	wrongLeaseReq.TLS = agentTLS
	wrongLeaseRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(wrongLeaseRes, wrongLeaseReq)
	if wrongLeaseRes.Code != http.StatusConflict {
		t.Fatalf("wrong lease must be rejected, status=%d body=%s", wrongLeaseRes.Code, wrongLeaseRes.Body.String())
	}

	certificateReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/"+created.Task.ID+"/certificate", strings.NewReader(
		"{\"leaseToken\":\""+polled.Tasks[0].LeaseToken+"\"}",
	))
	certificateReq.TLS = agentTLS
	certificateRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(certificateRes, certificateReq)
	if certificateRes.Code != http.StatusOK {
		t.Fatalf("certificate retrieval status=%d body=%s", certificateRes.Code, certificateRes.Body.String())
	}
	if certificateRes.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("certificate response must not be cached: %q", certificateRes.Header().Get("Cache-Control"))
	}
	var delivered struct {
		CertificatePEM string `json:"certificatePem"`
		PrivateKeyPEM string `json:"privateKeyPem"`
		FingerprintSHA256 string `json:"fingerprintSha256"`
	}
	if err = json.Unmarshal(certificateRes.Body.Bytes(), &delivered); err != nil {
		t.Fatal(err)
	}
	if delivered.CertificatePEM != string(certPEM) || delivered.PrivateKeyPEM != string(keyPEM) || delivered.FingerprintSHA256 != managed.FingerprintSHA256 {
		t.Fatal("leased Agent did not receive the expected certificate material")
	}
	requireAuditEvent(t, store, "agent:agent-linux", "agent.task.deliver", created.Task.ID, "leased")
	requireAuditEvent(t, store, "agent:agent-linux", "certificate.private_key.deliver", created.Task.ID, "success")
}

func makeNginxTestCertificate(t *testing.T, hostname string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{CommonName: hostname},
		DNSNames: []string{hostname},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24*time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certificatePEM, privateKeyPEM
}

func TestIISDeploymentTaskRequiresWindowsAgentAndUsesLeasedCertificateDelivery(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "iis-tasks.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	now := time.Now().UTC()
	for _, item := range []domain.Agent{
		{ID: "agent-windows", Name: "iis-01", OS: "windows", Arch: "amd64", LastSeen: now, CreatedAt: now},
		{ID: "agent-linux", Name: "nginx-01", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
	} {
		if err := store.CreateAgent(item); err != nil { t.Fatal(err) }
	}
	certPEM, keyPEM := makeNginxTestCertificate(t, "example.com")
	vault, err := security.NewVault(dir)
	if err != nil { t.Fatal(err) }
	certificateService := acmesvc.New(store, vault, 80)
	managed, err := certificateService.Import(context.Background(), acmesvc.ImportRequest{Domains: []string{"example.com"}, CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM)})
	if err != nil { t.Fatal(err) }
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	app.SetACMEService(certificateService)

	linuxReq := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-linux/deployments/iis", strings.NewReader(`{"certificateId":"`+managed.ID+`","siteName":"Default Web Site","serverName":"example.com"}`))
	linuxReq.Header.Set("Authorization", "Bearer admin-secret")
	linuxRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(linuxRes, linuxReq)
	if linuxRes.Code != http.StatusBadRequest { t.Fatalf("Linux Agent must be rejected, status=%d body=%s", linuxRes.Code, linuxRes.Body.String()) }

	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-windows/deployments/iis", strings.NewReader(`{"certificateId":"`+managed.ID+`","siteName":"Default Web Site","serverName":"example.com","httpsPort":443}`))
	createReq.Header.Set("Authorization", "Bearer admin-secret")
	createRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(createRes, createReq)
	if createRes.Code != http.StatusAccepted { t.Fatalf("create IIS deployment status=%d body=%s", createRes.Code, createRes.Body.String()) }
	var created struct { Task domain.AgentTask `json:"task"` }
	if err := json.Unmarshal(createRes.Body.Bytes(), &created); err != nil { t.Fatal(err) }
	if created.Task.Kind != "iis.deploy" || strings.Contains(string(created.Task.Payload), "privateKeyPem") { t.Fatalf("IIS task queue must contain metadata only: %#v", created.Task) }
	requireAuditEvent(t, store, "bootstrap-admin", "iis.deploy", created.Task.ID, "queued")
	var payload iisDeploymentPayload
	if err := json.Unmarshal(created.Task.Payload, &payload); err != nil { t.Fatal(err) }
	if payload.SiteName != "Default Web Site" || payload.ServerName != "example.com" || payload.HTTPSPort != 443 || payload.VerifyAddress != "127.0.0.1" || payload.VerifyPort != 443 { t.Fatalf("unexpected IIS deployment metadata: %#v", payload) }

	agentCert := &x509.Certificate{Subject: pkix.Name{CommonName: "agent-windows"}}
	agentTLS := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{agentCert}, VerifiedChains: [][]*x509.Certificate{{agentCert}}}
	pollReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/poll", strings.NewReader("{}"))
	pollReq.Header.Set(security.AgentTaskSigningProtocolHeader, security.AgentTaskSigningProtocolVersion)
	pollReq.TLS = agentTLS
	pollRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(pollRes, pollReq)
	if pollRes.Code != http.StatusOK { t.Fatalf("poll IIS task status=%d body=%s", pollRes.Code, pollRes.Body.String()) }
	var polled struct { Tasks []struct { ID string `json:"id"`; Kind string `json:"kind"`; LeaseToken string `json:"leaseToken"` } `json:"tasks"` }
	if err := json.Unmarshal(pollRes.Body.Bytes(), &polled); err != nil { t.Fatal(err) }
	if len(polled.Tasks) != 1 || polled.Tasks[0].ID != created.Task.ID || polled.Tasks[0].Kind != "iis.deploy" || polled.Tasks[0].LeaseToken == "" { t.Fatalf("unexpected IIS task delivery: %#v", polled.Tasks) }
	certificateReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/"+created.Task.ID+"/certificate", strings.NewReader(`{"leaseToken":"`+polled.Tasks[0].LeaseToken+`"}`))
	certificateReq.TLS = agentTLS
	certificateRes := httptest.NewRecorder()
	app.Handler().ServeHTTP(certificateRes, certificateReq)
	if certificateRes.Code != http.StatusOK { t.Fatalf("IIS certificate delivery status=%d body=%s", certificateRes.Code, certificateRes.Body.String()) }
	var delivered struct { CertificatePEM string `json:"certificatePem"`; PrivateKeyPEM string `json:"privateKeyPem"`; FingerprintSHA256 string `json:"fingerprintSha256"` }
	if err := json.Unmarshal(certificateRes.Body.Bytes(), &delivered); err != nil { t.Fatal(err) }
	if delivered.CertificatePEM != string(certPEM) || delivered.PrivateKeyPEM != string(keyPEM) || delivered.FingerprintSHA256 != managed.FingerprintSHA256 { t.Fatal("leased Windows Agent did not receive the expected certificate material") }
	requireAuditEvent(t, store, "agent:agent-windows", "agent.task.deliver", created.Task.ID, "leased")
	requireAuditEvent(t, store, "agent:agent-windows", "certificate.private_key.deliver", created.Task.ID, "success")
}


func requireAuditEvent(t *testing.T, store *storage.Store, actor, action, resource, result string) {
	t.Helper()
	items, err := store.ListAuditLogs(200)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.Actor == actor && item.Action == action && item.Resource == resource && item.Result == result {
			return
		}
	}
	t.Fatalf("missing audit event actor=%q action=%q resource=%q result=%q; events=%#v", actor, action, resource, result, items)
}
