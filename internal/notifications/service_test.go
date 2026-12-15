package notifications

import (
	"bufio"
	"context"
	"errors"
	"encoding/json"
	"io"
	"net"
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


func TestNotificationSecretsAreEncryptedAndClearable(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "notify-secrets.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	service := New(store, vault)

	const smtpPassword = "smtp-password-secret"
	const webhookToken = "webhook-token-secret"
	settings, err := service.SaveSettings(Update{
		Enabled: true,
		SMTPHost: "smtp.example.test",
		SMTPPort: 587,
		SMTPUsername: "sslguard",
		SMTPPassword: smtpPassword,
		SMTPFrom: "sslguard@example.test",
		SMTPRecipients: []string{"ops@example.test"},
		WebhookURL: "https://hooks.example.test/sslguard",
		WebhookToken: webhookToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !settings.SMTPPasswordConfigured || !settings.WebhookTokenConfigured {
		t.Fatalf("configured secret flags are missing: %#v", settings)
	}
	publicJSON, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{smtpPassword, webhookToken} {
		if strings.Contains(string(publicJSON), secret) {
			t.Fatalf("public notification settings exposed secret %q", secret)
		}
	}
	encrypted, err := store.GetNotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{smtpPassword, webhookToken} {
		if strings.Contains(string(encrypted), secret) {
			t.Fatalf("notification database value contains plaintext secret %q", secret)
		}
	}
	reloaded, err := service.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.SMTPPasswordConfigured || !reloaded.WebhookTokenConfigured {
		t.Fatalf("secret configuration was not preserved after reload: %#v", reloaded)
	}

	cleared, err := service.SaveSettings(Update{
		Enabled: true,
		WebhookURL: "https://hooks.example.test/sslguard",
		ClearSMTPPassword: true,
		ClearWebhookToken: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cleared.SMTPPasswordConfigured || cleared.WebhookTokenConfigured {
		t.Fatalf("clear-secret flags did not clear stored credentials: %#v", cleared)
	}
}

func TestWebhookRejectsHTTPSDowngradeRedirect(t *testing.T) {
	var downgradeRequests int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downgradeRequests++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	service := New(nil, nil)
	client := redirector.Client()
	client.CheckRedirect = service.client.CheckRedirect
	service.client = client

	err := service.sendWebhook(context.Background(), storedConfig{
		WebhookURL: redirector.URL,
		WebhookToken: "webhook-secret",
	}, Event{ID: "redirect-test", Type: "test", Title: "test"})
	if err == nil {
		t.Fatal("HTTPS webhook redirect to HTTP must be rejected")
	}
	if downgradeRequests != 0 {
		t.Fatal("webhook request followed an HTTPS-to-HTTP downgrade")
	}
	if strings.Contains(err.Error(), "webhook-secret") {
		t.Fatal("webhook error exposed the configured bearer token")
	}
}

func TestSMTPRefusesPlaintextWhenSTARTTLSIsUnavailable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	commands := make(chan []string, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			commands <- nil
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "220 local test SMTP ready\r\n")
		reader := bufio.NewReader(conn)
		var received []string
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				break
			}
			line = strings.TrimSpace(line)
			received = append(received, line)
			if strings.HasPrefix(line, "EHLO ") || strings.HasPrefix(line, "HELO ") {
				_, _ = io.WriteString(conn, "250-localhost\r\n250 SIZE 1024\r\n")
			} else if line == "QUIT" {
				_, _ = io.WriteString(conn, "221 bye\r\n")
				break
			} else {
				_, _ = io.WriteString(conn, "250 OK\r\n")
			}
		}
		commands <- received
	}()

	service := &Service{}
	cfg := storedConfig{
		SMTPHost: "127.0.0.1",
		SMTPPort: listener.Addr().(*net.TCPAddr).Port,
		SMTPUsername: "smtp-user",
		SMTPPassword: "smtp-password",
		SMTPFrom: "sslguard@example.test",
		SMTPRecipients: []string{"ops@example.test"},
	}
	err = service.sendSMTP(context.Background(), cfg, Event{Title: "test", Message: "must not be sent"})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("SMTP without STARTTLS must fail closed, got %v", err)
	}
	select {
	case received := <-commands:
		for _, command := range received {
			upper := strings.ToUpper(command)
			if strings.HasPrefix(upper, "AUTH ") || strings.HasPrefix(upper, "MAIL FROM:") ||
				strings.HasPrefix(upper, "RCPT TO:") || upper == "DATA" {
				t.Fatalf("SMTP sent credentials or message before STARTTLS: %q", command)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("local SMTP test server did not finish")
	}
}


func TestRedactDeliveryErrorRemovesConfiguredSecrets(t *testing.T) {
	err := redactDeliveryError(
		errors.New("SMTP rejected username=mail-user password=smtp-secret webhook=webhook-secret"),
		"mail-user", "smtp-secret", "webhook-secret",
	)
	if err == nil {
		t.Fatal("expected a sanitized delivery error")
	}
	for _, secret := range []string{"mail-user", "smtp-secret", "webhook-secret"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("notification delivery error leaked %q: %s", secret, err)
		}
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("sanitized error should retain a redaction marker: %s", err)
	}
}
