package notifications

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestSettingsEncryptSecretsAndSendWebhook(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "notify.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	vault, err := security.NewVault(dir)
	if err != nil { t.Fatal(err) }
	service := New(store, vault)

	var received Event
	webhook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { t.Errorf("method = %s, want POST", r.Method) }
		if r.Header.Get("Authorization") != "Bearer webhook-secret" { t.Errorf("webhook bearer token was not sent") }
		if r.Header.Get("Idempotency-Key") != "event-1" { t.Errorf("idempotency key missing") }
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil { t.Errorf("decode event: %v", err) }
		w.WriteHeader(http.StatusNoContent)
	}))
	defer webhook.Close()
	service.client = webhook.Client()

	settings, err := service.SaveSettings(Update{
		Enabled: true, WebhookURL: webhook.URL, WebhookToken: "webhook-secret",
	})
	if err != nil { t.Fatal(err) }
	if !settings.WebhookTokenConfigured || strings.Contains(strings.ToLower(strings.Join([]string{settings.WebhookURL}, "")), "webhook-secret") {
		t.Fatalf("public settings exposed or lost webhook secret: %#v", settings)
	}
	raw, err := store.GetNotificationSettings()
	if err != nil { t.Fatal(err) }
	if strings.Contains(string(raw), "webhook-secret") { t.Fatal("webhook token was stored without encryption") }

	event := Event{ID:"event-1", Type:"test", Title:"test", Message:"hello", OccurredAt:time.Now().UTC()}
	if err = service.Send(context.Background(), event); err != nil { t.Fatal(err) }
	if received.ID != event.ID || received.Message != event.Message { t.Fatalf("unexpected webhook event: %#v", received) }
}

func TestSettingsRejectInsecureWebhookAndMissingChannel(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "notify.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	vault, err := security.NewVault(dir)
	if err != nil { t.Fatal(err) }
	service := New(store, vault)
	if _, err = service.SaveSettings(Update{Enabled:true, WebhookURL:"http://example.com/hook"}); err == nil {
		t.Fatal("insecure HTTP webhook must be rejected")
	}
	if _, err = service.SaveSettings(Update{Enabled:true}); err == nil {
		t.Fatal("enabled notifications require at least one configured channel")
	}
}
