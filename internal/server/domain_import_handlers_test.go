package server

import (
	"encoding/json"
	"mime/multipart"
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

func TestDomainImportPreviewValidatesDuplicatesAndScopes(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "domain-import-preview.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateDomain(domain.Domain{
		ID: "existing-domain", Hostname: "already.example.com", Port: 443,
		SNI: "already.example.com", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, token := range []struct {
		id, role, value string
		domainIDs       []string
	}{
		{id: "viewer-import", role: "viewer", value: "viewer-import-secret"},
		{id: "scoped-import", role: "operator", value: "scoped-import-secret", domainIDs: []string{"existing-domain"}},
	} {
		if err := store.CreateAccessToken(domain.AccessToken{
			ID: token.id, Name: token.id, Role: token.role, DomainIDs: token.domainIDs, CreatedAt: now,
		}, security.TokenHash(token.value)); err != nil {
			t.Fatal(err)
		}
	}
	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-import-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")

	csvData := "hostname,port,sni\nNew.Example.com,443,\nalready.example.com,443,\nnew.example.com,443,\nbad host,443,\n"
	preview := domainImportMultipartRequest(t, app.Handler(), "POST", "/api/v1/domains/import/preview", "bootstrap-import-secret", "domains.csv", csvData)
	if preview.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s, want %d", preview.Code, preview.Body.String(), http.StatusOK)
	}
	var result domainImportPreview
	if err := json.Unmarshal(preview.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 4 || result.ValidCount != 1 || result.ErrorCount != 3 {
		t.Fatalf("unexpected import preview: %#v", result)
	}
	if result.Items[0].Hostname != "new.example.com" || !result.Items[0].Valid {
		t.Fatalf("first row was not normalized and accepted: %#v", result.Items[0])
	}
	if !result.Items[1].Duplicate || !result.Items[2].Duplicate || result.Items[3].Valid {
		t.Fatalf("existing, in-file duplicate, or invalid rows were not detected: %#v", result.Items)
	}
	domains, err := store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 {
		t.Fatalf("preview must not create domains; found %d", len(domains))
	}

	if denied := domainImportMultipartRequest(t, app.Handler(), "POST", "/api/v1/domains/import/preview", "viewer-import-secret", "domains.csv", csvData); denied.Code != http.StatusForbidden {
		t.Fatalf("viewer preview status=%d body=%s, want %d", denied.Code, denied.Body.String(), http.StatusForbidden)
	}
	if denied := domainImportMultipartRequest(t, app.Handler(), "POST", "/api/v1/domains/import/preview", "scoped-import-secret", "domains.csv", csvData); denied.Code != http.StatusForbidden {
		t.Fatalf("scoped operator preview status=%d body=%s, want %d", denied.Code, denied.Body.String(), http.StatusForbidden)
	}

	invalidCommit := domainImportMultipartRequest(t, app.Handler(), "POST", "/api/v1/domains/import", "bootstrap-import-secret", "domains.csv", csvData)
	if invalidCommit.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid import commit status=%d body=%s, want %d", invalidCommit.Code, invalidCommit.Body.String(), http.StatusUnprocessableEntity)
	}
	domains, err = store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 {
		t.Fatalf("invalid import must be all-or-nothing; found %d domains", len(domains))
	}
}

func TestDomainImportCommitCreatesDomainsAndProbeJobs(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "domain-import-commit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-import-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
	csvData := "hostname,port,sni\n127.0.0.1,1,\n127.0.0.2,1,\n"
	response := domainImportMultipartRequest(t, app.Handler(), "POST", "/api/v1/domains/import", "bootstrap-import-secret", "domains.csv", csvData)
	if response.Code != http.StatusAccepted {
		t.Fatalf("import commit status=%d body=%s, want %d", response.Code, response.Body.String(), http.StatusAccepted)
	}
	var result struct {
		Count  int      `json:"count"`
		JobIDs []string `json:"jobIds"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Count != 2 || len(result.JobIDs) != 2 {
		t.Fatalf("unexpected import commit response: %#v", result)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		complete := true
		for _, id := range result.JobIDs {
			job, err := store.GetJob(id)
			if err != nil {
				t.Fatalf("read imported probe job: %v", err)
			}
			if job.Status == "queued" || job.Status == "running" {
				complete = false
			}
		}
		if complete {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("imported probe jobs did not complete in time: %v", result.JobIDs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	domains, err := store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 2 {
		t.Fatalf("import created %d domains, want 2", len(domains))
	}
	for _, item := range domains {
		if item.Status != "error" {
			t.Fatalf("private-address probe should be safely rejected and marked error: %#v", item)
		}
	}
}

func domainImportMultipartRequest(t *testing.T, handler http.Handler, method, path, token, filename, content string) *httptest.ResponseRecorder {
	return domainImportMultipartRequestWithGroup(t, handler, method, path, token, "", filename, content)
}

func domainImportMultipartRequestWithGroup(t *testing.T, handler http.Handler, method, path, token, groupID, filename, content string) *httptest.ResponseRecorder {
	t.Helper()
	var body strings.Builder
	writer := multipart.NewWriter(&body)
	if groupID != "" {
		if err := writer.WriteField("groupId", groupID); err != nil {
			t.Fatal(err)
		}
	}
	file, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, path, strings.NewReader(body.String()))
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}


func TestDomainImportAssignsDomainsToSelectedGroup(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "domain-import-group.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateDomainGroup(domain.DomainGroup{
		ID: "import-group", Name: "Imported domains", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-import-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
	csvData := "hostname,port,sni\n127.0.0.1,1,\n"

	invalidGroup := domainImportMultipartRequestWithGroup(t, app.Handler(), "POST", "/api/v1/domains/import/preview",
		"bootstrap-import-secret", "missing-group", "domains.csv", csvData)
	if invalidGroup.Code != http.StatusBadRequest {
		t.Fatalf("missing import group preview status=%d body=%s, want %d", invalidGroup.Code, invalidGroup.Body.String(), http.StatusBadRequest)
	}

	preview := domainImportMultipartRequestWithGroup(t, app.Handler(), "POST", "/api/v1/domains/import/preview",
		"bootstrap-import-secret", "import-group", "domains.csv", csvData)
	if preview.Code != http.StatusOK {
		t.Fatalf("group import preview status=%d body=%s, want %d", preview.Code, preview.Body.String(), http.StatusOK)
	}
	committed := domainImportMultipartRequestWithGroup(t, app.Handler(), "POST", "/api/v1/domains/import",
		"bootstrap-import-secret", "import-group", "domains.csv", csvData)
	if committed.Code != http.StatusAccepted {
		t.Fatalf("group import commit status=%d body=%s, want %d", committed.Code, committed.Body.String(), http.StatusAccepted)
	}
	domains, err := store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 || domains[0].GroupID != "import-group" {
		t.Fatalf("imported domain was not assigned to the selected group: %#v", domains)
	}
}
