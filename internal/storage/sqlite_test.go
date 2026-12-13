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
