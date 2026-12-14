package server

import (
	"database/sql"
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

func TestDomainEditAndDeleteRoutesRespectScopes(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "domain-routes.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	for _, item := range []domain.Domain{
		{ID: "domain-a", Hostname: "old.example.com", Port: 443, SNI: "old.example.com", CreatedAt: now},
		{ID: "domain-b", Hostname: "duplicate.example.com", Port: 443, SNI: "duplicate.example.com", CreatedAt: now},
	} {
		if err := store.CreateDomain(item); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SaveProbe("domain-a", domain.Certificate{
		ID: "certificate-a", DomainID: "domain-a", Subject: "CN=old.example.com",
		Issuer: "Test CA", SerialNumber: "01", FingerprintSHA256: "fingerprint-a",
		DNSNames: []string{"old.example.com"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), ChainLength: 2, ChainValid: true, DiscoveredAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateJob(domain.Job{
		ID: "job-a", DomainID: "domain-a", Kind: "certificate_probe",
		Status: "succeeded", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		id, name, role, token string
		domainIDs             []string
	}{
		{id: "operator-domain", name: "Domain Operator", role: "operator", token: "operator-domain-secret", domainIDs: []string{"domain-a"}},
		{id: "viewer-domain", name: "Read Only", role: "viewer", token: "viewer-domain-secret"},
	} {
		if err := store.CreateAccessToken(domain.AccessToken{
			ID: item.id, Name: item.name, Role: item.role, DomainIDs: item.domainIDs, CreatedAt: now,
		}, security.TokenHash(item.token)); err != nil {
			t.Fatal(err)
		}
	}

	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-domain-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, true, "test")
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

	duplicate := request(http.MethodPut, "/api/v1/domains/domain-a", "operator-domain-secret",
		`{"hostname":"duplicate.example.com","port":443,"sni":"duplicate.example.com"}`)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate domain update status=%d body=%s, want %d", duplicate.Code, duplicate.Body.String(), http.StatusConflict)
	}

	if denied := request(http.MethodPut, "/api/v1/domains/domain-b", "operator-domain-secret",
		`{"hostname":"other.example.com","port":443}`); denied.Code != http.StatusForbidden {
		t.Fatalf("unassigned domain update status=%d body=%s, want %d", denied.Code, denied.Body.String(), http.StatusForbidden)
	}

	updated := request(http.MethodPut, "/api/v1/domains/domain-a", "operator-domain-secret",
		`{"hostname":"127.0.0.1","port":1,"sni":"tls.example.net"}`)
	if updated.Code != http.StatusAccepted {
		t.Fatalf("domain update status=%d body=%s, want %d", updated.Code, updated.Body.String(), http.StatusAccepted)
	}
	var updateBody struct {
		Domain domain.Domain `json:"domain"`
		JobID  string        `json:"jobId"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &updateBody); err != nil {
		t.Fatal(err)
	}
	if updateBody.Domain.Hostname != "127.0.0.1" || updateBody.Domain.Port != 1 || updateBody.Domain.SNI != "tls.example.net" || updateBody.JobID == "" {
		t.Fatalf("unexpected updated domain response: %#v", updateBody)
	}
	stored, err := store.GetDomain("domain-a")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Hostname != "127.0.0.1" || stored.Port != 1 || stored.SNI != "tls.example.net" {
		t.Fatalf("updated domain was not persisted: %#v", stored)
	}

	if denied := request(http.MethodDelete, "/api/v1/domains/domain-a", "viewer-domain-secret", ""); denied.Code != http.StatusForbidden {
		t.Fatalf("viewer domain delete status=%d body=%s, want %d", denied.Code, denied.Body.String(), http.StatusForbidden)
	}
	if denied := request(http.MethodDelete, "/api/v1/domains/domain-b", "operator-domain-secret", ""); denied.Code != http.StatusForbidden {
		t.Fatalf("unassigned domain delete status=%d body=%s, want %d", denied.Code, denied.Body.String(), http.StatusForbidden)
	}

	deleted := request(http.MethodDelete, "/api/v1/domains/domain-a", "operator-domain-secret", "")
	if deleted.Code != http.StatusOK {
		t.Fatalf("assigned domain delete status=%d body=%s, want %d", deleted.Code, deleted.Body.String(), http.StatusOK)
	}
	if _, err := store.GetDomain("domain-a"); err != sql.ErrNoRows {
		t.Fatalf("deleted domain lookup error=%v, want sql.ErrNoRows", err)
	}
	if _, err := store.GetJob("job-a"); err != sql.ErrNoRows {
		t.Fatalf("deleted domain job lookup error=%v, want sql.ErrNoRows", err)
	}
	if denied := request(http.MethodPost, "/api/v1/domains", "operator-domain-secret",
		`{"hostname":"new-global.example.com","port":443}`); denied.Code != http.StatusForbidden {
		t.Fatalf("operator token became global after deleting its only scoped domain: status=%d body=%s", denied.Code, denied.Body.String())
	}
	accessToken, err := store.AuthenticateAccessToken(security.TokenHash("operator-domain-secret"), now)
	if err != nil {
		t.Fatal(err)
	}
	if !accessToken.Scoped || len(accessToken.DomainIDs) != 1 || accessToken.DomainIDs[0] != "domain-a" {
		t.Fatalf("deleted domain scope must remain as an inert scope, got %#v", accessToken)
	}
	certificates, err := store.ListCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(certificates) != 0 {
		t.Fatalf("discovered certificate snapshot was not deleted: %#v", certificates)
	}

	adminDeleted := request(http.MethodDelete, "/api/v1/domains/domain-b", "bootstrap-domain-secret", "")
	if adminDeleted.Code != http.StatusOK {
		t.Fatalf("bootstrap admin domain delete status=%d body=%s, want %d", adminDeleted.Code, adminDeleted.Body.String(), http.StatusOK)
	}
	remaining, err := store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("domains remain after deletion: %#v", remaining)
	}
}
