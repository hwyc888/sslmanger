package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestAdminAPIRequiresBearerToken(t *testing.T) {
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
	app := New(store, "secret-token", "enroll-token", filepath.Join(dir, "enrollment.token"), ca, false, "test")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil)
	res := httptest.NewRecorder()
	app.Handler().ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestDecodeJSONAllowsPFXPayload(t *testing.T) {
	var request struct {
		Payload string `json:"payload"`
	}
	body := `{"payload":"` + strings.Repeat("a", 2*1024*1024) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	res := httptest.NewRecorder()
	if err := decodeJSON(res, req, &request); err != nil {
		t.Fatalf("decode PFX-sized request: %v", err)
	}
	if len(request.Payload) != 2*1024*1024 {
		t.Fatalf("payload length=%d, want %d", len(request.Payload), 2*1024*1024)
	}
}
