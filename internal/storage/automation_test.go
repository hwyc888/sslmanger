package storage

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func TestRenewalPolicyClaimRetryAndSuccess(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "automation.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()

	now := time.Now().UTC().Truncate(time.Second)
	cert := domain.ManagedCertificate{
		ID: "renew-1", Domains: []string{"renew.example.com"}, CA: "letsencrypt",
		Challenge: "http-01", Subject: "CN=renew.example.com", Issuer: "Example CA",
		SerialNumber: "1", FingerprintSHA256: "AABB", NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(20*24*time.Hour), Status: "active", LastIssuedAt: now,
		CreatedAt: now, UpdatedAt: now, CertificatePEM: []byte("certificate"),
		IssuerPEM: []byte("issuer"), PrivateKeyEncrypted: []byte("encrypted-key"),
		DNSCredentialEncrypted: []byte{},
	}
	if err = store.SaveManagedCertificate(cert); err != nil { t.Fatal(err) }
	if err = store.SaveRenewalPolicy(domain.RenewalPolicy{
		CertificateID: cert.ID, Enabled: true, RenewBeforeDays: 30,
	}); err != nil { t.Fatal(err) }

	policies, err := store.GetRenewalPolicies()
	if err != nil { t.Fatal(err) }
	if len(policies) != 1 || !policies[0].Enabled || policies[0].RenewBeforeDays != 30 {
		t.Fatalf("unexpected renewal policies: %#v", policies)
	}
	claimed, err := store.ClaimDueRenewals(now, 20*time.Minute, 10)
	if err != nil { t.Fatal(err) }
	if len(claimed) != 1 || claimed[0].CertificateID != cert.ID {
		t.Fatalf("expected one due renewal candidate, got %#v", claimed)
	}
	if err = store.FinishRenewal(cert.ID, false, now, time.Hour, "temporary ACME failure"); err != nil { t.Fatal(err) }
	claimed, err = store.ClaimDueRenewals(now.Add(30*time.Minute), 20*time.Minute, 10)
	if err != nil { t.Fatal(err) }
	if len(claimed) != 0 { t.Fatalf("renewal retry was claimed before backoff: %#v", claimed) }
	claimed, err = store.ClaimDueRenewals(now.Add(2*time.Hour), 20*time.Minute, 10)
	if err != nil { t.Fatal(err) }
	if len(claimed) != 1 || claimed[0].ConsecutiveFailures != 1 {
		t.Fatalf("expected retry candidate with one failure, got %#v", claimed)
	}

	cert.NotAfter = now.Add(90*24*time.Hour)
	cert.FingerprintSHA256 = "CCDD"
	cert.UpdatedAt = now.Add(2*time.Hour)
	if err = store.SaveManagedCertificate(cert); err != nil { t.Fatal(err) }
	if err = store.FinishRenewal(cert.ID, true, now.Add(2*time.Hour), 0, ""); err != nil { t.Fatal(err) }
	claimed, err = store.ClaimDueRenewals(now.Add(3*time.Hour), 20*time.Minute, 10)
	if err != nil { t.Fatal(err) }
	if len(claimed) != 0 { t.Fatalf("successfully renewed certificate should not be due: %#v", claimed) }
	policies, err = store.GetRenewalPolicies()
	if err != nil { t.Fatal(err) }
	if policies[0].ConsecutiveFailures != 0 || policies[0].LastSuccessAt == nil || policies[0].LastError != "" {
		t.Fatalf("successful renewal did not reset policy state: %#v", policies[0])
	}
}

func TestNotificationEventDeduplicationAndRetry(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "notifications.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	now := time.Now().UTC().Truncate(time.Second)
	cert := domain.ManagedCertificate{
		ID: "notify-1", Domains: []string{"notify.example.com"}, CA: "manual",
		Challenge: "manual", Subject: "CN=notify.example.com", Issuer: "Example CA",
		SerialNumber: "2", FingerprintSHA256: "1122", NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24*time.Hour), Status: "active", LastIssuedAt: now,
		CreatedAt: now, UpdatedAt: now, CertificatePEM: []byte("certificate"),
		IssuerPEM: []byte("issuer"), PrivateKeyEncrypted: []byte("encrypted-key"),
		DNSCredentialEncrypted: []byte{},
	}
	if err = store.SaveManagedCertificate(cert); err != nil { t.Fatal(err) }
	payload, _ := json.Marshal(map[string]string{"title":"expiry"})
	event := domain.NotificationEvent{
		CertificateID: cert.ID, FingerprintSHA256: cert.FingerprintSHA256,
		EventKey: "expiry:30", EventType: "certificate_expiry", Payload: payload,
	}
	created, err := store.EnqueueNotificationEvent(event, now)
	if err != nil || !created { t.Fatalf("enqueue first event: created=%v err=%v", created, err) }
	created, err = store.EnqueueNotificationEvent(event, now)
	if err != nil || created { t.Fatalf("duplicate event should be ignored: created=%v err=%v", created, err) }

	claimed, err := store.ClaimNotificationEvents(now, time.Minute, 10)
	if err != nil { t.Fatal(err) }
	if len(claimed) != 1 || claimed[0].Attempts != 1 || claimed[0].Status != "sending" {
		t.Fatalf("unexpected first claim: %#v", claimed)
	}
	if err = store.FinishNotificationEvent(claimed[0].ID, false, now, time.Hour, "temporary delivery error", claimed[0].Attempts); err != nil { t.Fatal(err) }
	claimed, err = store.ClaimNotificationEvents(now.Add(30*time.Minute), time.Minute, 10)
	if err != nil { t.Fatal(err) }
	if len(claimed) != 0 { t.Fatalf("event retry was claimed too early: %#v", claimed) }
	claimed, err = store.ClaimNotificationEvents(now.Add(2*time.Hour), time.Minute, 10)
	if err != nil { t.Fatal(err) }
	if len(claimed) != 1 || claimed[0].Attempts != 2 { t.Fatalf("expected second delivery attempt: %#v", claimed) }
	if err = store.FinishNotificationEvent(claimed[0].ID, true, now.Add(2*time.Hour), 0, "", claimed[0].Attempts); err != nil { t.Fatal(err) }
	items, err := store.ListNotificationEvents(10)
	if err != nil { t.Fatal(err) }
	if len(items) != 1 || items[0].Status != "sent" || items[0].SentAt == nil {
		t.Fatalf("notification event should be marked sent: %#v", items)
	}
}
