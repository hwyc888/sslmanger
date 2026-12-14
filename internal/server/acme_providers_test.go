package server

import (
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

func TestCustomACMEProviderRoutesAreBootstrapAdminOnly(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "custom-providers.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = store.CreateAccessToken(domain.AccessToken{
		ID: "operator-provider", Name: "Operator", Role: "operator", CreatedAt: time.Now().UTC(),
	}, security.TokenHash("operator-secret")); err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}

	if res := request(http.MethodGet, "/api/v1/acme/providers", "bootstrap-secret", ""); res.Code != http.StatusOK {
		t.Fatalf("admin provider list status=%d body=%s", res.Code, res.Body.String())
	}
	for _, item := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/acme/providers", `{"name":"Corp CA","directoryUrl":"https://acme.example.com/directory"}`},
		{http.MethodPost, "/api/v1/acme/providers/test", `{"directoryUrl":"https://acme.example.com/directory"}`},
		{http.MethodPut, "/api/v1/acme/providers/provider-1", `{"name":"Corp CA","directoryUrl":"https://acme.example.com/directory"}`},
		{http.MethodDelete, "/api/v1/acme/providers/provider-1", ""},
	} {
		if res := request(item.method, item.path, "operator-secret", item.body); res.Code != http.StatusForbidden {
			t.Errorf("operator %s %s status=%d body=%s", item.method, item.path, res.Code, res.Body.String())
		}
	}
	if res := request(http.MethodPost, "/api/v1/acme/providers/test", "bootstrap-secret", `{"directoryUrl":"http://127.0.0.1/directory"}`); res.Code != http.StatusBadRequest {
		t.Fatalf("unsafe directory test status=%d body=%s", res.Code, res.Body.String())
	}
}
func TestDNSCredentialValuesAreRedactedFromErrors(t *testing.T) {
	secrets := map[string]string{
		"accessKeyId": "test-access-id",
		"accessKeySecret": "test-access-secret",
		"sessionToken": "test-session-token",
	}
	message := "provider rejected test-access-id and test-access-secret"
	redacted := redactSecrets(message, dnsCredentialValues(secrets)...)
	for _, secret := range []string{"test-access-id", "test-access-secret"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret %q leaked in error: %s", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("expected redacted marker, got: %s", redacted)
	}
}

func TestDNSProviderPermissionTestIsOwnerOnlyAndDoesNotEchoCredentials(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "dns-provider-test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = store.CreateAccessToken(domain.AccessToken{
		ID: "operator-dns-test", Name: "Operator", Role: "operator", CreatedAt: time.Now().UTC(),
	}, security.TokenHash("operator-dns-secret")); err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-dns-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	request := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		body := `{"provider":"unknown","domain":"example.com","dnsCredentials":{"apiToken":"must-not-leak"}}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/acme/dns-providers/test", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}
	if res := request("operator-dns-secret"); res.Code != http.StatusForbidden {
		t.Fatalf("operator DNS test status=%d body=%s", res.Code, res.Body.String())
	}
	res := request("bootstrap-dns-secret")
	if res.Code != http.StatusBadRequest {
		t.Fatalf("unsupported provider status=%d body=%s", res.Code, res.Body.String())
	}
	if strings.Contains(res.Body.String(), "must-not-leak") {
		t.Fatalf("DNS credentials leaked in response: %s", res.Body.String())
	}
	logs, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range logs {
		if item.Action == "acme.dns_provider.test" && strings.Contains(item.Resource, "example.com") {
			return
		}
	}
	t.Fatal("DNS provider permission test was not audited")
}

func TestDNSProviderPermissionTestIsOwnerOnlyAndAudited(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "dns-provider-permission-test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = store.CreateAccessToken(domain.AccessToken{
		ID: "operator-dns-test", Name: "Operator", Role: "operator", CreatedAt: time.Now().UTC(),
	}, security.TokenHash("operator-dns-secret")); err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-dns-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	request := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		body := `{"provider":"unknown","domain":"example.com","dnsCredentials":{"apiToken":"must-not-leak"}}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/acme/dns-providers/test", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}
	if res := request("operator-dns-secret"); res.Code != http.StatusForbidden {
		t.Fatalf("operator DNS permission test status=%d body=%s", res.Code, res.Body.String())
	}
	res := request("bootstrap-dns-secret")
	if res.Code != http.StatusBadRequest {
		t.Fatalf("unsupported provider status=%d body=%s", res.Code, res.Body.String())
	}
	if strings.Contains(res.Body.String(), "must-not-leak") {
		t.Fatalf("DNS credential leaked in response: %s", res.Body.String())
	}
	logs, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range logs {
		if item.Action == "acme.dns_provider.test" && item.Resource == "unknown:example.com" && item.Result == "failed" {
			return
		}
	}
	t.Fatal("DNS provider permission test failure was not audited")
}
