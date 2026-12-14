package storage

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func TestStoreDomainAndOneTimeEnrollmentToken(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	d := domain.Domain{ID: "domain-1", Hostname: "example.com", Port: 443, SNI: "example.com", CreatedAt: time.Now().UTC()}
	if err := store.CreateDomain(d); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Hostname != "example.com" {
		t.Fatalf("unexpected domains: %#v", items)
	}
	if err := store.AddEnrollmentToken("token-1", "hash-1", time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	ok, err := store.ConsumeEnrollmentToken("hash-1")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("first token consumption should succeed")
	}
	ok, err = store.ConsumeEnrollmentToken("hash-1")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("second token consumption must fail")
	}
}

func TestOpenMigratesLegacyAgentTaskSignatureColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`
CREATE TABLE agent_tasks (
 id TEXT PRIMARY KEY,
 agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
 kind TEXT NOT NULL,
 payload_json TEXT NOT NULL DEFAULT '{}',
 status TEXT NOT NULL CHECK(status IN ('queued','leased','succeeded','failed')),
 attempts INTEGER NOT NULL DEFAULT 0,
 max_attempts INTEGER NOT NULL DEFAULT 3,
 lease_token TEXT NOT NULL DEFAULT '',
 lease_expires_at_ns INTEGER NOT NULL DEFAULT 0,
 result_json TEXT NOT NULL DEFAULT '',
 error TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 completed_at TEXT
)`)
	if err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.db.Query("PRAGMA table_info(agent_tasks)")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		if name == "signature" {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("legacy agent_tasks table was not migrated with a signature column")
	}
}


func TestStoreUpdateDomainResetsProbeState(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "domain-update.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	item := domain.Domain{ID: "domain-update", Hostname: "old.example.com", Port: 443, SNI: "old.example.com", CreatedAt: now}
	if err := store.CreateDomain(item); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkProbeError(item.ID, "previous probe failed"); err != nil {
		t.Fatal(err)
	}
	item.Hostname, item.Port, item.SNI = "new.example.com", 8443, "tls.example.net"
	if err := store.UpdateDomain(item); err != nil {
		t.Fatal(err)
	}
	updated, err := store.GetDomain(item.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Hostname != "new.example.com" || updated.Port != 8443 || updated.SNI != "tls.example.net" {
		t.Fatalf("domain settings were not updated: %#v", updated)
	}
	if updated.Status != "pending" || updated.LastProbeAt != nil || updated.LastError != "" {
		t.Fatalf("domain probe state was not reset: %#v", updated)
	}
	if err := store.UpdateDomain(domain.Domain{ID: "missing-domain", Hostname: "missing.example.com", Port: 443, SNI: "missing.example.com"}); err != sql.ErrNoRows {
		t.Fatalf("update missing domain error=%v, want sql.ErrNoRows", err)
	}
}

func TestStoreDeleteDomainRemovesOnlyRelatedInventory(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "domain-delete.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	item := domain.Domain{ID: "domain-delete", Hostname: "delete.example.com", Port: 443, SNI: "delete.example.com", CreatedAt: now}
	if err := store.CreateDomain(item); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveProbe(item.ID, domain.Certificate{
		ID: "certificate-delete", DomainID: item.ID, Subject: "CN=delete.example.com",
		Issuer: "Test CA", SerialNumber: "01", FingerprintSHA256: "fingerprint",
		DNSNames: []string{"delete.example.com"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), ChainLength: 2, ChainValid: true, DiscoveredAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateJob(domain.Job{ID: "job-delete", DomainID: item.ID, Kind: "certificate_probe", Status: "succeeded", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "domain-delete-token", Name: "Scoped domain operator", Role: "operator",
		DomainIDs: []string{item.ID}, CreatedAt: now,
	}, "domain-delete-token-hash"); err != nil {
		t.Fatal(err)
	}

	if err := store.DeleteDomain(item.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetDomain(item.ID); err != sql.ErrNoRows {
		t.Fatalf("deleted domain lookup error=%v, want sql.ErrNoRows", err)
	}
	if _, err := store.GetJob("job-delete"); err != sql.ErrNoRows {
		t.Fatalf("deleted domain job lookup error=%v, want sql.ErrNoRows", err)
	}
	certificates, err := store.ListCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(certificates) != 0 {
		t.Fatalf("discovered certificates were not deleted with their domain: %#v", certificates)
	}
	accessToken, err := store.AuthenticateAccessToken("domain-delete-token-hash", now)
	if err != nil {
		t.Fatal(err)
	}
	if !accessToken.Scoped || len(accessToken.DomainIDs) != 1 || accessToken.DomainIDs[0] != item.ID {
		t.Fatalf("deleting a domain must preserve its stale token scope so the token cannot become global: %#v", accessToken)
	}
	if err := store.DeleteDomain(item.ID); err != sql.ErrNoRows {
		t.Fatalf("delete missing domain error=%v, want sql.ErrNoRows", err)
	}
}
