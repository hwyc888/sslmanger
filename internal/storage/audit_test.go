package storage

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditLogsAreAppendOnlyOnExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	now := time.Now().UTC()
	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(`
CREATE TABLE audit_logs (
	id TEXT PRIMARY KEY,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	resource TEXT NOT NULL,
	result TEXT NOT NULL,
	created_at TEXT NOT NULL
)`); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(
		"INSERT INTO audit_logs(id,actor,action,resource,result,created_at) VALUES(?,?,?,?,?,?)",
		"legacy-entry", "bootstrap-admin", "existing.action", "existing-resource", "success", now.Format(time.RFC3339Nano),
	); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	items, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != "legacy-entry" {
		t.Fatalf("existing audit records were not preserved by migration: %#v", items)
	}
	entry := items[0]

	if _, err := store.db.Exec("UPDATE audit_logs SET result=? WHERE id=?", "tampered", entry.ID); err == nil || !strings.Contains(err.Error(), "audit log entries are immutable") {
		t.Fatalf("audit UPDATE error=%v, want immutable-record rejection", err)
	}
	if _, err := store.db.Exec("DELETE FROM audit_logs WHERE id=?", entry.ID); err == nil || !strings.Contains(err.Error(), "audit log entries are immutable") {
		t.Fatalf("audit DELETE error=%v, want immutable-record rejection", err)
	}
	if _, err := store.db.Exec(
		"INSERT OR REPLACE INTO audit_logs(id,actor,action,resource,result,created_at) VALUES(?,?,?,?,?,?)",
		entry.ID, "attacker", "replace", "resource", "tampered", entry.CreatedAt.Format(time.RFC3339Nano),
	); err == nil || !strings.Contains(err.Error(), "audit log entries are immutable") {
		t.Fatalf("audit REPLACE error=%v, want immutable-record rejection", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	items, err = store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != entry.ID || items[0].Result != "success" {
		t.Fatalf("audit entry changed after rejected mutation and reopen: %#v", items)
	}

	if err := store.WriteAudit("automation", "test.append", "resource-2", "success", now.Add(time.Second)); err != nil {
		t.Fatalf("append after migration/reopen failed: %v", err)
	}
	items, err = store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("audit entry count after append=%d, want 2", len(items))
	}
}
