package notifications

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

const configPurpose = security.NotificationSettingsPurpose

type Service struct {
	store *storage.Store
	vault *security.Vault
	client *http.Client
}

type Settings struct {
	Enabled bool `json:"enabled"`
	SMTPHost string `json:"smtpHost"`
	SMTPPort int `json:"smtpPort"`
	SMTPUsername string `json:"smtpUsername"`
	SMTPFrom string `json:"smtpFrom"`
	SMTPRecipients []string `json:"smtpRecipients"`
	SMTPPasswordConfigured bool `json:"smtpPasswordConfigured"`
	WebhookURL string `json:"webhookUrl"`
	WebhookTokenConfigured bool `json:"webhookTokenConfigured"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type Update struct {
	Enabled bool `json:"enabled"`
	SMTPHost string `json:"smtpHost"`
	SMTPPort int `json:"smtpPort"`
	SMTPUsername string `json:"smtpUsername"`
	SMTPPassword string `json:"smtpPassword,omitempty"`
	ClearSMTPPassword bool `json:"clearSmtpPassword,omitempty"`
	SMTPFrom string `json:"smtpFrom"`
	SMTPRecipients []string `json:"smtpRecipients"`
	WebhookURL string `json:"webhookUrl"`
	WebhookToken string `json:"webhookToken,omitempty"`
	ClearWebhookToken bool `json:"clearWebhookToken,omitempty"`
}

type Event struct {
	ID string `json:"id"`
	Type string `json:"type"`
	Title string `json:"title"`
	Message string `json:"message"`
	CertificateID string `json:"certificateId,omitempty"`
	Domains []string `json:"domains,omitempty"`
	FingerprintSHA256 string `json:"fingerprintSha256,omitempty"`
	NotAfter time.Time `json:"notAfter,omitempty"`
	DaysRemaining int `json:"daysRemaining,omitempty"`
	OccurredAt time.Time `json:"occurredAt"`
}

type storedConfig struct {
	Enabled bool `json:"enabled"`
	SMTPHost string `json:"smtpHost"`
	SMTPPort int `json:"smtpPort"`
	SMTPUsername string `json:"smtpUsername"`
	SMTPPassword string `json:"smtpPassword"`
	SMTPFrom string `json:"smtpFrom"`
	SMTPRecipients []string `json:"smtpRecipients"`
	WebhookURL string `json:"webhookUrl"`
	WebhookToken string `json:"webhookToken"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func New(store *storage.Store, vault *security.Vault) *Service {
	return NewWithHTTPClient(store, vault, nil)
}

// NewWithHTTPClient allows the internal service to use a caller-provided
// transport while retaining the mandatory HTTPS-only redirect policy.
func NewWithHTTPClient(store *storage.Store, vault *security.Vault, client *http.Client) *Service {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	} else {
		copy := *client
		client = &copy
		if client.Timeout <= 0 {
			client.Timeout = 10 * time.Second
		}
	}
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != "https" {
			return errors.New("webhook redirects must remain HTTPS")
		}
		if len(via) >= 3 {
			return errors.New("too many webhook redirects")
		}
		return nil
	}
	return &Service{store: store, vault: vault, client: client}
}

func (s *Service) GetSettings() (Settings, error) {
	cfg, err := s.load()
	if err != nil { return Settings{}, err }
	return publicSettings(cfg), nil
}

func (s *Service) SaveSettings(update Update) (Settings, error) {
	cfg, err := s.load()
	if err != nil { return Settings{}, err }
	cfg.Enabled = update.Enabled
	cfg.SMTPHost = strings.TrimSpace(update.SMTPHost)
	cfg.SMTPPort = update.SMTPPort
	cfg.SMTPUsername = strings.TrimSpace(update.SMTPUsername)
	cfg.SMTPFrom = strings.TrimSpace(update.SMTPFrom)
	cfg.SMTPRecipients = normalizeRecipients(update.SMTPRecipients)
	cfg.WebhookURL = strings.TrimSpace(update.WebhookURL)
	if update.ClearSMTPPassword { cfg.SMTPPassword = "" } else if update.SMTPPassword != "" { cfg.SMTPPassword = update.SMTPPassword }
	if update.ClearWebhookToken { cfg.WebhookToken = "" } else if update.WebhookToken != "" { cfg.WebhookToken = update.WebhookToken }
	if cfg.SMTPHost == "" {
		cfg.SMTPPort, cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPFrom = 0, "", "", ""
		cfg.SMTPRecipients = nil
	}
	if cfg.WebhookURL == "" { cfg.WebhookToken = "" }
	if cfg.SMTPHost != "" && cfg.SMTPPort == 0 { cfg.SMTPPort = 587 }
	if err = validateConfig(cfg); err != nil { return Settings{}, err }
	cfg.UpdatedAt = time.Now().UTC()
	encoded, err := json.Marshal(cfg)
	if err != nil { return Settings{}, err }
	encrypted, err := s.vault.Encrypt(configPurpose, encoded)
	if err != nil { return Settings{}, err }
	if err = s.store.SaveNotificationSettings(encrypted, cfg.UpdatedAt); err != nil { return Settings{}, err }
	return publicSettings(cfg), nil
}

func (s *Service) Test(ctx context.Context) error {
	return s.Send(ctx, Event{Type: "test", Title: "SSLGuard 通知测试", Message: "SSLGuard 通知通道配置成功，系统已能够向此目标发送通知。", OccurredAt: time.Now().UTC()})
}

func (s *Service) Send(ctx context.Context, event Event) error {
	cfg, err := s.load()
	if err != nil { return err }
	if !cfg.Enabled { return errors.New("notification delivery is disabled") }
	if cfg.SMTPHost == "" && cfg.WebhookURL == "" { return errors.New("no notification channel is configured") }
	var failures []error
	if cfg.SMTPHost != "" {
		if err = s.sendSMTP(ctx, cfg, event); err != nil {
			failures = append(failures, fmt.Errorf("SMTP delivery failed: %w", redactDeliveryError(err, cfg.SMTPUsername, cfg.SMTPPassword, cfg.WebhookToken)))
		}
	}
	if cfg.WebhookURL != "" {
		if err = s.sendWebhook(ctx, cfg, event); err != nil {
			failures = append(failures, fmt.Errorf("webhook delivery failed: %w", redactDeliveryError(err, cfg.SMTPUsername, cfg.SMTPPassword, cfg.WebhookToken)))
		}
	}
	return errors.Join(failures...)
}

func redactDeliveryError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[REDACTED]")
		}
	}
	return errors.New(message)
}

func (s *Service) load() (storedConfig, error) {
	var cfg storedConfig
	encrypted, err := s.store.GetNotificationSettings()
	if errors.Is(err, sql.ErrNoRows) { return cfg, nil }
	if err != nil { return cfg, err }
	plain, err := s.vault.Decrypt(configPurpose, encrypted)
	if err != nil { return cfg, fmt.Errorf("decrypt notification settings: %w", err) }
	if err = json.Unmarshal(plain, &cfg); err != nil { return cfg, fmt.Errorf("decode notification settings: %w", err) }
	return cfg, nil
}

func publicSettings(cfg storedConfig) Settings {
	return Settings{
		Enabled: cfg.Enabled, SMTPHost: cfg.SMTPHost, SMTPPort: cfg.SMTPPort,
		SMTPUsername: cfg.SMTPUsername, SMTPFrom: cfg.SMTPFrom,
		SMTPRecipients: append([]string(nil), cfg.SMTPRecipients...),
		SMTPPasswordConfigured: cfg.SMTPPassword != "",
		WebhookURL: cfg.WebhookURL, WebhookTokenConfigured: cfg.WebhookToken != "",
		UpdatedAt: cfg.UpdatedAt,
	}
}

func validateConfig(cfg storedConfig) error {
	if cfg.SMTPHost != "" {
		if strings.ContainsAny(cfg.SMTPHost, "/\\@ :") { return errors.New("SMTP host must be a hostname without scheme or port") }
		if cfg.SMTPPort < 1 || cfg.SMTPPort > 65535 { return errors.New("SMTP port must be between 1 and 65535") }
		if cfg.SMTPFrom == "" || len(cfg.SMTPRecipients) == 0 { return errors.New("SMTP sender and at least one recipient are required") }
		if _, err := mail.ParseAddress(cfg.SMTPFrom); err != nil { return fmt.Errorf("invalid SMTP sender address: %w", err) }
		for _, recipient := range cfg.SMTPRecipients {
			if _, err := mail.ParseAddress(recipient); err != nil { return fmt.Errorf("invalid SMTP recipient address %q: %w", recipient, err) }
		}
		if cfg.SMTPUsername != "" && cfg.SMTPPassword == "" { return errors.New("SMTP password is required when SMTP username is set") }
	}
	if cfg.WebhookURL != "" {
		parsed, err := url.Parse(cfg.WebhookURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return errors.New("webhook URL must be a valid HTTPS URL without embedded credentials")
		}
	}
	if cfg.Enabled && cfg.SMTPHost == "" && cfg.WebhookURL == "" { return errors.New("enable at least one notification channel") }
	return nil
}

func normalizeRecipients(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" { continue }
		key := strings.ToLower(value)
		if _, exists := seen[key]; exists { continue }
		seen[key] = struct{}{}
		result = append(result, value)
	}
	return result
}

func (s *Service) sendSMTP(ctx context.Context, cfg storedConfig, event Event) error {
	from, err := mail.ParseAddress(cfg.SMTPFrom)
	if err != nil { return err }
	recipients := make([]*mail.Address, 0, len(cfg.SMTPRecipients))
	for _, value := range cfg.SMTPRecipients {
		address, parseErr := mail.ParseAddress(value)
		if parseErr != nil { return parseErr }
		recipients = append(recipients, address)
	}
	address := net.JoinHostPort(cfg.SMTPHost, strconv.Itoa(cfg.SMTPPort))
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil { return err }
	deadline := time.Now().Add(10 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = conn.SetDeadline(deadline)
	client, err := smtp.NewClient(conn, cfg.SMTPHost)
	if err != nil { conn.Close(); return err }
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); !ok { return errors.New("SMTP server does not advertise STARTTLS; refusing plaintext delivery") }
	if err = client.StartTLS(&tls.Config{ServerName: cfg.SMTPHost, MinVersion: tls.VersionTLS12}); err != nil { return err }
	if cfg.SMTPUsername != "" {
		if err = client.Auth(smtp.PlainAuth("", cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPHost)); err != nil { return err }
	}
	if err = client.Mail(from.Address); err != nil { return err }
	for _, recipient := range recipients { if err = client.Rcpt(recipient.Address); err != nil { return err } }
	writer, err := client.Data()
	if err != nil { return err }
	subject := mime.QEncoding.Encode("UTF-8", safeHeader(event.Title))
	body := strings.TrimSpace(event.Message)
	if body == "" { body = event.Title }
	message := "From: " + from.String() + "\r\nTo: " + formatRecipients(recipients) +
		"\r\nSubject: " + subject + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body + "\r\n"
	if _, err = io.WriteString(writer, message); err != nil { _ = writer.Close(); return err }
	if err = writer.Close(); err != nil { return err }
	return client.Quit()
}

func (s *Service) sendWebhook(ctx context.Context, cfg storedConfig, event Event) error {
	body, err := json.Marshal(event)
	if err != nil { return err }
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, strings.NewReader(string(body)))
	if err != nil { return err }
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "SSLGuard/0.6")
	if event.ID != "" { request.Header.Set("Idempotency-Key", event.ID) }
	if cfg.WebhookToken != "" { request.Header.Set("Authorization", "Bearer "+cfg.WebhookToken) }
	response, err := s.client.Do(request)
	if err != nil { return errors.New("webhook request failed") }
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 { return fmt.Errorf("webhook returned HTTP %d", response.StatusCode) }
	return nil
}

func formatRecipients(values []*mail.Address) string {
	items := make([]string, 0, len(values))
	for _, value := range values { items = append(items, value.String()) }
	return strings.Join(items, ", ")
}

func safeHeader(value string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(value)
}
