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

func TestBatchDomainOperationsAreAtomicAndRespectScopes(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "domain-batch-routes.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	for _, item := range []domain.Domain{
		{ID: "domain-a", Hostname: "a.example.com", Port: 443, SNI: "a.example.com", CreatedAt: now},
		{ID: "domain-b", Hostname: "b.example.com", Port: 443, SNI: "b.example.com", CreatedAt: now},
		{ID: "domain-c", Hostname: "c.example.com", Port: 443, SNI: "c.example.com", CreatedAt: now},
	} {
		if err := store.CreateDomain(item); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []struct {
		id, name, role, token string
		domainIDs             []string
	}{
		{id: "operator-batch", name: "Domain Operator", role: "operator", token: "operator-batch-secret", domainIDs: []string{"domain-a", "domain-b"}},
		{id: "viewer-batch", name: "Read Only", role: "viewer", token: "viewer-batch-secret"},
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
	app := New(store, "bootstrap-batch-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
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
	waitForJobs := func(ids []string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			complete := true
			for _, id := range ids {
				job, err := store.GetJob(id)
				if err != nil {
					t.Fatalf("read probe job %s: %v", id, err)
				}
				if job.Status == "queued" || job.Status == "running" {
					complete = false
				}
			}
			if complete {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("probe jobs did not complete in time: %v", ids)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	if duplicate := request(http.MethodPost, "/api/v1/domains/batch-probe", "operator-batch-secret",
		`{"ids":["domain-a","domain-a"]}`); duplicate.Code != http.StatusBadRequest {
		t.Fatalf("duplicate batch IDs status=%d body=%s, want %d", duplicate.Code, duplicate.Body.String(), http.StatusBadRequest)
	}
	if empty := request(http.MethodDelete, "/api/v1/domains/batch", "operator-batch-secret", `{"ids":[]}`); empty.Code != http.StatusBadRequest {
		t.Fatalf("empty batch delete status=%d body=%s, want %d", empty.Code, empty.Body.String(), http.StatusBadRequest)
	}

	conflict := request(http.MethodPut, "/api/v1/domains/batch", "operator-batch-secret",
		`{"domains":[{"id":"domain-a","hostname":"c.example.com","port":443},{"id":"domain-b","hostname":"must-rollback.example.com","port":443}]}`)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("conflicting batch update status=%d body=%s, want %d", conflict.Code, conflict.Body.String(), http.StatusConflict)
	}
	for _, test := range []struct {
		id, hostname string
	}{
		{"domain-a", "a.example.com"},
		{"domain-b", "b.example.com"},
	} {
		stored, err := store.GetDomain(test.id)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Hostname != test.hostname {
			t.Fatalf("conflicting batch update partially changed %s to %q", test.id, stored.Hostname)
		}
	}

	unauthorized := request(http.MethodPut, "/api/v1/domains/batch", "operator-batch-secret",
		`{"domains":[{"id":"domain-a","hostname":"changed-a.example.com","port":443},{"id":"domain-c","hostname":"changed-c.example.com","port":443}]}`)
	if unauthorized.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope batch update status=%d body=%s, want %d", unauthorized.Code, unauthorized.Body.String(), http.StatusForbidden)
	}
	unchanged, err := store.GetDomain("domain-a")
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.Hostname != "a.example.com" {
		t.Fatalf("unauthorized batch update partially changed domain-a: %#v", unchanged)
	}

	updated := request(http.MethodPut, "/api/v1/domains/batch", "operator-batch-secret",
		`{"domains":[{"id":"domain-a","hostname":"127.0.0.1","port":443,"sni":"tls.example.net"},{"id":"domain-b","hostname":"127.0.0.2","port":8443,"sni":""}]}`)
	if updated.Code != http.StatusAccepted {
		t.Fatalf("batch update status=%d body=%s, want %d", updated.Code, updated.Body.String(), http.StatusAccepted)
	}
	var updateBody struct {
		Count  int      `json:"count"`
		JobIDs []string `json:"jobIds"`
		Items  []domain.Domain `json:"items"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &updateBody); err != nil {
		t.Fatal(err)
	}
	if updateBody.Count != 2 || len(updateBody.JobIDs) != 2 || len(updateBody.Items) != 2 {
		t.Fatalf("unexpected batch update response: %#v", updateBody)
	}
	waitForJobs(updateBody.JobIDs)
	for _, test := range []struct {
		id, hostname, sni string
		port              int
	}{
		{"domain-a", "127.0.0.1", "tls.example.net", 443},
		{"domain-b", "127.0.0.2", "127.0.0.2", 8443},
	} {
		stored, err := store.GetDomain(test.id)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Hostname != test.hostname || stored.Port != test.port || stored.SNI != test.sni {
			t.Fatalf("unexpected batch-updated domain %s: %#v", test.id, stored)
		}
	}

	probed := request(http.MethodPost, "/api/v1/domains/batch-probe", "operator-batch-secret",
		`{"ids":["domain-a","domain-b"]}`)
	if probed.Code != http.StatusAccepted {
		t.Fatalf("batch probe status=%d body=%s, want %d", probed.Code, probed.Body.String(), http.StatusAccepted)
	}
	var probeBody struct {
		Count  int      `json:"count"`
		JobIDs []string `json:"jobIds"`
	}
	if err := json.Unmarshal(probed.Body.Bytes(), &probeBody); err != nil {
		t.Fatal(err)
	}
	if probeBody.Count != 2 || len(probeBody.JobIDs) != 2 {
		t.Fatalf("unexpected batch probe response: %#v", probeBody)
	}
	waitForJobs(probeBody.JobIDs)

	if denied := request(http.MethodDelete, "/api/v1/domains/batch", "viewer-batch-secret", `{"ids":["domain-a"]}`); denied.Code != http.StatusForbidden {
		t.Fatalf("viewer batch delete status=%d body=%s, want %d", denied.Code, denied.Body.String(), http.StatusForbidden)
	}
	if denied := request(http.MethodDelete, "/api/v1/domains/batch", "operator-batch-secret", `{"ids":["domain-a","domain-c"]}`); denied.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope batch delete status=%d body=%s, want %d", denied.Code, denied.Body.String(), http.StatusForbidden)
	}
	if _, err := store.GetDomain("domain-a"); err != nil {
		t.Fatalf("unauthorized batch delete removed domain-a: %v", err)
	}

	deleted := request(http.MethodDelete, "/api/v1/domains/batch", "operator-batch-secret", `{"ids":["domain-a","domain-b"]}`)
	if deleted.Code != http.StatusOK {
		t.Fatalf("batch delete status=%d body=%s, want %d", deleted.Code, deleted.Body.String(), http.StatusOK)
	}
	var deleteBody struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(deleted.Body.Bytes(), &deleteBody); err != nil {
		t.Fatal(err)
	}
	if deleteBody.Count != 2 {
		t.Fatalf("batch delete count=%d, want 2", deleteBody.Count)
	}
	for _, id := range []string{"domain-a", "domain-b"} {
		if _, err := store.GetDomain(id); err != sql.ErrNoRows {
			t.Fatalf("batch-deleted domain %s lookup error=%v, want sql.ErrNoRows", id, err)
		}
	}
	if _, err := store.GetDomain("domain-c"); err != nil {
		t.Fatalf("unselected domain-c was deleted: %v", err)
	}
	accessToken, err := store.AuthenticateAccessToken(security.TokenHash("operator-batch-secret"), now)
	if err != nil {
		t.Fatal(err)
	}
	if !accessToken.Scoped || len(accessToken.DomainIDs) != 2 {
		t.Fatalf("batch deletion must preserve stale domain scopes to avoid privilege expansion: %#v", accessToken)
	}
	if denied := request(http.MethodPost, "/api/v1/domains", "operator-batch-secret",
		`{"hostname":"global.example.com","port":443}`); denied.Code != http.StatusForbidden {
		t.Fatalf("operator token became global after batch deletion: status=%d body=%s", denied.Code, denied.Body.String())
	}
}
