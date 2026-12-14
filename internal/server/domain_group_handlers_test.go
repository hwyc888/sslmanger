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

func TestDomainGroupsRespectScopesAndKeepDomainsOnDelete(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "domain-groups-api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	for _, group := range []domain.DomainGroup{
		{ID: "group-a", Name: "Customer A", Description: "First customer", CreatedAt: now, UpdatedAt: now},
		{ID: "group-b", Name: "Customer B", Description: "Second customer", CreatedAt: now, UpdatedAt: now},
	} {
		if err := store.CreateDomainGroup(group); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []domain.Domain{
		{ID: "domain-a", Hostname: "127.0.0.1", Port: 1, SNI: "127.0.0.1", GroupID: "group-a", CreatedAt: now},
		{ID: "domain-b", Hostname: "127.0.0.2", Port: 1, SNI: "127.0.0.2", GroupID: "group-b", CreatedAt: now},
	} {
		if err := store.CreateDomain(item); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SaveProbe("domain-a", domain.Certificate{
		ID: "group-certificate", DomainID: "domain-a", Subject: "CN=127.0.0.1",
		Issuer: "Test CA", SerialNumber: "01", FingerprintSHA256: "group-fingerprint",
		DNSNames: []string{"127.0.0.1"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), ChainLength: 1, ChainValid: true, DiscoveredAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "scoped-group-operator", Name: "Customer A Operator", Role: "operator",
		DomainIDs: []string{"domain-a"}, CreatedAt: now,
	}, security.TokenHash("scoped-group-secret")); err != nil {
		t.Fatal(err)
	}

	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-group-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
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

	listed := request(http.MethodGet, "/api/v1/domain-groups", "scoped-group-secret", "")
	if listed.Code != http.StatusOK {
		t.Fatalf("scoped group list status=%d body=%s, want %d", listed.Code, listed.Body.String(), http.StatusOK)
	}
	var listBody struct {
		Items []domain.DomainGroup `json:"items"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	if len(listBody.Items) != 1 || listBody.Items[0].ID != "group-a" || listBody.Items[0].DomainCount != 1 {
		t.Fatalf("scoped group list exposed unrelated groups or wrong counts: %#v", listBody.Items)
	}

	for _, test := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/v1/domain-groups", `{"name":"Forbidden Group"}`},
		{http.MethodPut, "/api/v1/domain-groups/group-a", `{"name":"Renamed Customer A"}`},
		{http.MethodDelete, "/api/v1/domain-groups/group-a", ""},
		{http.MethodPut, "/api/v1/domains/domain-a", `{"hostname":"127.0.0.1","port":1,"groupId":"group-b"}`},
	} {
		denied := request(test.method, test.path, "scoped-group-secret", test.body)
		if denied.Code != http.StatusForbidden {
			t.Fatalf("scoped request %s %s status=%d body=%s, want %d", test.method, test.path, denied.Code, denied.Body.String(), http.StatusForbidden)
		}
	}

	created := request(http.MethodPost, "/api/v1/domain-groups", "bootstrap-group-secret",
		`{"name":"Operations","description":"Shared infrastructure"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create group status=%d body=%s, want %d", created.Code, created.Body.String(), http.StatusCreated)
	}
	var createdBody struct {
		Group domain.DomainGroup `json:"group"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil {
		t.Fatal(err)
	}
	if createdBody.Group.ID == "" || createdBody.Group.Name != "Operations" {
		t.Fatalf("unexpected created group response: %#v", createdBody)
	}
	duplicate := request(http.MethodPost, "/api/v1/domain-groups", "bootstrap-group-secret",
		`{"name":"operations"}`)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate group create status=%d body=%s, want %d", duplicate.Code, duplicate.Body.String(), http.StatusConflict)
	}

	updated := request(http.MethodPut, "/api/v1/domains/domain-a", "bootstrap-group-secret",
		`{"hostname":"127.0.0.1","port":1,"groupId":"group-b"}`)
	if updated.Code != http.StatusAccepted {
		t.Fatalf("move domain to another group status=%d body=%s, want %d", updated.Code, updated.Body.String(), http.StatusAccepted)
	}
	moved, err := store.GetDomain("domain-a")
	if err != nil {
		t.Fatal(err)
	}
	if moved.GroupID != "group-b" {
		t.Fatalf("domain was not moved to group-b: %#v", moved)
	}

	deleted := request(http.MethodDelete, "/api/v1/domain-groups/group-b", "bootstrap-group-secret", "")
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete group status=%d body=%s, want %d", deleted.Code, deleted.Body.String(), http.StatusOK)
	}
	for _, id := range []string{"domain-a", "domain-b"} {
		item, err := store.GetDomain(id)
		if err != nil {
			t.Fatalf("group deletion removed domain %s: %v", id, err)
		}
		if item.GroupID != "" {
			t.Fatalf("domain %s was not left ungrouped: %#v", id, item)
		}
	}
	certificates, err := store.ListCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(certificates) != 1 || certificates[0].ID != "group-certificate" {
		t.Fatalf("group deletion must preserve certificate snapshots: %#v", certificates)
	}
	if _, err := store.GetDomainGroup("group-b"); err != sql.ErrNoRows {
		t.Fatalf("deleted group lookup error=%v, want sql.ErrNoRows", err)
	}
}
