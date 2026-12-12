package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestManagedCertificateEndpointsRequireAdmin(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ca, err := security.EnsureAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "admin-secret", "enroll-secret", filepath.Join(dir, "enrollment.token"), ca, false, "test")
	for _, target := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/acme/issue"},
		{http.MethodGet, "/api/v1/managed-certificates"},
		{http.MethodGet, "/api/v1/managed-certificates/not-a-real-id/download"},
	} {
		req := httptest.NewRequest(target.method, target.path, nil)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s status=%d, want %d", target.method, target.path, res.Code, http.StatusUnauthorized)
		}
	}
}
