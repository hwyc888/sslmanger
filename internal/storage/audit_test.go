package storage

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditLogsAreAppendOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	if err := store.WriteAudit("bootstrap-admin", "test.create", "resource-1", "success", now); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListAuditLogs(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("audit entry count=%d, want 1", len(items))
	}
	entry := items[0]

	if _, err := store.db.Exec("UPDATE audit_logs SET result=? WHERE id=?", "tampered", entry.ID); err == nil || !strings.Contains(err.Error(), "audit log entries are immutable") {
		t.Fatalf("audit UPDATE error=%v, want immutable-record rejection", err)
	}
	if _, err := store.db.Exec("DELETE FROM audit_logs WHERE id=?", entry.ID); err == nil || !strings.Contains(err.Error(), "audit log entries are immutable") {
		t.Fatalf("audit DELETE error=%v, want immutable-record rejection", err)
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
