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

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestNotificationOutboxDeduplicatesAndRetriesDelivery(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "notification-outbox.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	cert := domain.ManagedCertificate{
		ID: "cert-notification-outbox",
		Domains: []string{"example.test"},
		CA: "manual",
		Email: "ops@example.test",
		Challenge: "manual",
		Subject: "CN=example.test",
		Issuer: "CN=Test CA",
		SerialNumber: "01",
		FingerprintSHA256: "AABBCC",
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour),
		Status: "active",
		LastIssuedAt: now,
		CreatedAt: now,
		UpdatedAt: now,
		CertificatePEM: []byte("test-certificate-pem"),
		IssuerPEM: []byte("test-issuer-pem"),
		PrivateKeyEncrypted: []byte("test-private-key-ciphertext"),
		DNSCredentialEncrypted: []byte("test-dns-ciphertext"),
	}
	if err := store.SaveManagedCertificate(cert); err != nil {
		t.Fatal(err)
	}
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	service := notifications.New(store, vault)

	var calls int
	var idempotencyKeys []string
	webhook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost {
			t.Errorf("webhook method=%s, want POST", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer outbox-webhook-secret" {
			t.Error("webhook bearer token was not sent")
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			t.Error("webhook idempotency key was not set")
		}
		idempotencyKeys = append(idempotencyKeys, key)
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer webhook.Close()

	client := webhook.Client()
	client.CheckRedirect = service.client.CheckRedirect
	service.client = client
	if _, err := service.SaveSettings(notifications.Update{
		Enabled: true,
		WebhookURL: webhook.URL,
		WebhookToken: "outbox-webhook-secret",
	}); err != nil {
		t.Fatal(err)
	}

	app := New(store, "bootstrap-outbox-secret", "enrollment-outbox-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	app.SetNotificationService(service)

	payload, err := json.Marshal(notifications.Event{
		Type: "certificate.expiry",
		Title: "Certificate expires soon",
		Message: "example.test expires soon",
		OccurredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	event := domain.NotificationEvent{
		CertificateID: cert.ID,
		FingerprintSHA256: cert.FingerprintSHA256,
		EventKey: "expiry:30",
		EventType: "certificate.expiry",
		Payload: payload,
	}
	inserted, err := store.EnqueueNotificationEvent(event, now)
	if err != nil || !inserted {
		t.Fatalf("enqueue notification event: inserted=%v err=%v", inserted, err)
	}
	inserted, err = store.EnqueueNotificationEvent(event, now)
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("duplicate certificate/fingerprint/event key was enqueued twice")
	}

	beforeFirstAttempt := time.Now().UTC()
	app.deliverPendingNotifications(context.Background(), now)
	afterFirstAttempt := time.Now().UTC()

	items, err := store.ListNotificationEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("notification event count=%d, want 1", len(items))
	}
	item := items[0]
	if item.Status != "pending" || item.Attempts != 1 {
		t.Fatalf("failed first delivery should be pending with one attempt: %#v", item)
	}
	if !strings.Contains(item.LastError, "503") {
		t.Fatalf("failed delivery did not retain the HTTP status: %q", item.LastError)
	}
	minimumRetry := beforeFirstAttempt.Add(15 * time.Minute)
	maximumRetry := afterFirstAttempt.Add(15 * time.Minute)
	if item.NextAttemptAt.Before(minimumRetry) || item.NextAttemptAt.After(maximumRetry) {
		t.Fatalf("first retry time=%s, want within [%s,%s]", item.NextAttemptAt, minimumRetry, maximumRetry)
	}

	app.deliverPendingNotifications(context.Background(), item.NextAttemptAt.Add(time.Second))
	items, err = store.ListNotificationEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("notification event count after retry=%d, want 1", len(items))
	}
	item = items[0]
	if item.Status != "sent" || item.Attempts != 2 || item.SentAt == nil || item.LastError != "" {
		t.Fatalf("successful retry did not finish the outbox event: %#v", item)
	}
	if calls != 2 || len(idempotencyKeys) != 2 || idempotencyKeys[0] != item.ID || idempotencyKeys[1] != item.ID {
		t.Fatalf("retries did not reuse one stable idempotency key: calls=%d keys=%v event=%s", calls, idempotencyKeys, item.ID)
	}
}

func TestNotificationRetryDelaySchedule(t *testing.T) {
	cases := []struct {
		attempt int
		want time.Duration
	}{
		{attempt: 0, want: 15 * time.Minute},
		{attempt: 1, want: 15 * time.Minute},
		{attempt: 2, want: time.Hour},
		{attempt: 3, want: 6 * time.Hour},
		{attempt: 4, want: 24 * time.Hour},
		{attempt: 10, want: 24 * time.Hour},
	}
	for _, test := range cases {
		if got := notificationRetryDelay(test.attempt); got != test.want {
			t.Errorf("notificationRetryDelay(%d)=%s, want %s", test.attempt, got, test.want)
		}
	}
}
