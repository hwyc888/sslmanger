package storage

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)


func TestOpenMigratesLegacyACMEAccountsToEABScopedIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-acme.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`
CREATE TABLE acme_accounts (
 id TEXT PRIMARY KEY, ca_url TEXT NOT NULL, email TEXT NOT NULL, private_key_encrypted BLOB NOT NULL,
 registration_json BLOB NOT NULL, updated_at TEXT NOT NULL, UNIQUE(ca_url,email)
);
CREATE TABLE managed_certificates (
 id TEXT PRIMARY KEY, domains_json TEXT NOT NULL, ca TEXT NOT NULL, email TEXT NOT NULL,
 challenge TEXT NOT NULL, dns_provider TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL, issuer TEXT NOT NULL,
 serial_number TEXT NOT NULL, fingerprint_sha256 TEXT NOT NULL, not_before TEXT NOT NULL, not_after TEXT NOT NULL,
 status TEXT NOT NULL, last_issued_at TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 certificate_pem BLOB NOT NULL, issuer_pem BLOB NOT NULL, private_key_encrypted BLOB NOT NULL,
 dns_credential_encrypted BLOB NOT NULL
);`)
	if err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	updated := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := legacy.Exec(`INSERT INTO acme_accounts(id,ca_url,email,private_key_encrypted,registration_json,updated_at)
VALUES('legacy-account','https://acme.example.test/directory','admin@example.test',X'0102','{}',?)`, updated); err != nil {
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

	legacyAccount, err := store.GetACMEAccount("https://acme.example.test/directory", "admin@example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	if legacyAccount.EABKid != "" || string(legacyAccount.PrivateKeyEncrypted) != string([]byte{1, 2}) {
		t.Fatalf("legacy ACME account was not preserved: %#v", legacyAccount)
	}

	second := domain.ACMEAccount{
		CAURL: "https://acme.example.test/directory", Email: "admin@example.test", EABKid: "order-two-kid",
		PrivateKeyEncrypted: []byte{3, 4}, RegistrationJSON: []byte(`{"accountURL":"https://acme.example.test/acct/2"}`),
		UpdatedAt: time.Now().UTC(),
	}
	if err := store.SaveACMEAccount(second); err != nil {
		t.Fatal(err)
	}
	gotSecond, err := store.GetACMEAccount(second.CAURL, second.Email, second.EABKid)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotSecond.PrivateKeyEncrypted) != string(second.PrivateKeyEncrypted) {
		t.Fatalf("new EAB-scoped account was not saved: %#v", gotSecond)
	}

	hasEABKid, err := tableHasColumn(store.db, "managed_certificates", "eab_kid")
	if err != nil {
		t.Fatal(err)
	}
	if !hasEABKid {
		t.Fatal("legacy managed_certificates table was not migrated with eab_kid")
	}
}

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


func TestStoreBatchDomainOperationsAreAtomic(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "domain-batch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	for _, item := range []domain.Domain{
		{ID: "domain-1", Hostname: "one.example.com", Port: 443, SNI: "one.example.com", CreatedAt: now},
		{ID: "domain-2", Hostname: "two.example.com", Port: 443, SNI: "two.example.com", CreatedAt: now},
		{ID: "domain-3", Hostname: "reserved.example.com", Port: 443, SNI: "reserved.example.com", CreatedAt: now},
	} {
		if err := store.CreateDomain(item); err != nil {
			t.Fatal(err)
		}
	}

	updates := []domain.Domain{
		{ID: "domain-1", Hostname: "new-one.example.com", Port: 8443, SNI: "tls-one.example.com"},
		{ID: "domain-2", Hostname: "new-two.example.com", Port: 9443, SNI: "new-two.example.com"},
	}
	jobs := []domain.Job{
		{ID: "batch-job-1", DomainID: "domain-1", Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now},
		{ID: "batch-job-2", DomainID: "domain-2", Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now},
	}
	if err := store.UpdateDomainsAndCreateJobs(updates, jobs); err != nil {
		t.Fatalf("update domains and create jobs: %v", err)
	}
	for i, id := range []string{"domain-1", "domain-2"} {
		stored, err := store.GetDomain(id)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Hostname != updates[i].Hostname || stored.Port != updates[i].Port || stored.SNI != updates[i].SNI || stored.Status != "pending" {
			t.Fatalf("unexpected updated domain %s: %#v", id, stored)
		}
		if _, err := store.GetJob(jobs[i].ID); err != nil {
			t.Fatalf("probe job %s was not committed with domain update: %v", jobs[i].ID, err)
		}
	}

	conflicting := []domain.Domain{
		{ID: "domain-1", Hostname: "reserved.example.com", Port: 443, SNI: "reserved.example.com"},
		{ID: "domain-2", Hostname: "must-rollback.example.com", Port: 443, SNI: "must-rollback.example.com"},
	}
	failedJobs := []domain.Job{
		{ID: "failed-batch-job-1", DomainID: "domain-1", Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now},
		{ID: "failed-batch-job-2", DomainID: "domain-2", Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now},
	}
	if err := store.UpdateDomainsAndCreateJobs(conflicting, failedJobs); err == nil {
		t.Fatal("conflicting batch update should fail")
	}
	for i, id := range []string{"domain-1", "domain-2"} {
		stored, err := store.GetDomain(id)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Hostname != updates[i].Hostname || stored.Port != updates[i].Port {
			t.Fatalf("failed batch update partially changed %s: %#v", id, stored)
		}
		if _, err := store.GetJob(failedJobs[i].ID); err != sql.ErrNoRows {
			t.Fatalf("failed batch update left job %s behind: %v", failedJobs[i].ID, err)
		}
	}

	for _, item := range updates {
		if err := store.SaveProbe(item.ID, domain.Certificate{
			ID: "cert-" + item.ID, DomainID: item.ID, Subject: "CN=" + item.Hostname,
			Issuer: "Test CA", SerialNumber: "01", FingerprintSHA256: "fingerprint-" + item.ID,
			DNSNames: []string{item.Hostname}, NotBefore: now.Add(-time.Hour),
			NotAfter: now.Add(24 * time.Hour), ChainLength: 2, ChainValid: true, DiscoveredAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	if err := store.DeleteDomains([]string{"domain-1", "missing-domain"}); err != sql.ErrNoRows {
		t.Fatalf("partial batch delete error=%v, want sql.ErrNoRows", err)
	}
	for _, id := range []string{"domain-1", "domain-2"} {
		if _, err := store.GetDomain(id); err != nil {
			t.Fatalf("failed batch delete removed %s: %v", id, err)
		}
	}
	certificates, err := store.ListCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(certificates) != 2 {
		t.Fatalf("failed batch delete changed certificate inventory: got %d, want 2", len(certificates))
	}

	if err := store.DeleteDomains([]string{"domain-1", "domain-2"}); err != nil {
		t.Fatalf("delete selected domains: %v", err)
	}
	for _, id := range []string{"domain-1", "domain-2"} {
		if _, err := store.GetDomain(id); err != sql.ErrNoRows {
			t.Fatalf("deleted domain %s lookup error=%v, want sql.ErrNoRows", id, err)
		}
	}
	if _, err := store.GetDomain("domain-3"); err != nil {
		t.Fatalf("unselected domain was deleted: %v", err)
	}
	for _, id := range []string{"batch-job-1", "batch-job-2"} {
		if _, err := store.GetJob(id); err != sql.ErrNoRows {
			t.Fatalf("deleted domain job %s lookup error=%v, want sql.ErrNoRows", id, err)
		}
	}
	certificates, err = store.ListCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(certificates) != 0 {
		t.Fatalf("deleted domains retained discovered certificate snapshots: %#v", certificates)
	}
}

func TestStoreCreateJobsIsAtomic(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "batch-jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	jobs := []domain.Job{
		{ID: "job-first", DomainID: "domain-first", Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now},
		{ID: "job-first", DomainID: "domain-second", Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now},
	}
	if err := store.CreateJobs(jobs); err == nil {
		t.Fatal("duplicate job IDs should fail the batch")
	}
	if _, err := store.GetJob("job-first"); err != sql.ErrNoRows {
		t.Fatalf("failed batch job insert was not rolled back: %v", err)
	}
}


func TestStoreCreateDomainsAndJobsIsAtomic(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "domain-import.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	if err := store.CreateDomain(domain.Domain{
		ID: "existing", Hostname: "existing.example.com", Port: 443, SNI: "existing.example.com", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	domains := []domain.Domain{
		{ID: "import-one", Hostname: "one.example.com", Port: 443, SNI: "one.example.com", CreatedAt: now},
		{ID: "import-two", Hostname: "existing.example.com", Port: 443, SNI: "existing.example.com", CreatedAt: now},
	}
	jobs := []domain.Job{
		{ID: "import-job-one", DomainID: "import-one", Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now},
		{ID: "import-job-two", DomainID: "import-two", Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now},
	}
	if err := store.CreateDomainsAndJobs(domains, jobs); err == nil {
		t.Fatal("duplicate domain should fail the complete import transaction")
	}
	if _, err := store.GetDomain("import-one"); err != sql.ErrNoRows {
		t.Fatalf("failed import partially inserted first domain: %v", err)
	}
	if _, err := store.GetJob("import-job-one"); err != sql.ErrNoRows {
		t.Fatalf("failed import partially inserted first job: %v", err)
	}

	domains[1] = domain.Domain{ID: "import-two", Hostname: "two.example.com", Port: 8443, SNI: "two.example.com", CreatedAt: now}
	if err := store.CreateDomainsAndJobs(domains, jobs); err != nil {
		t.Fatalf("create domains and probe jobs atomically: %v", err)
	}
	for index, item := range domains {
		stored, err := store.GetDomain(item.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Hostname != item.Hostname || stored.Port != item.Port || stored.SNI != item.SNI {
			t.Fatalf("imported domain mismatch: got %#v, want %#v", stored, item)
		}
		if _, err := store.GetJob(jobs[index].ID); err != nil {
			t.Fatalf("imported domain probe job missing: %v", err)
		}
	}
}


func TestStoreDomainGroupCRUDAndDomainAssignment(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "domain-groups.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	group := domain.DomainGroup{
		ID: "production", Name: "Production", Description: "Production domains",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := store.CreateDomainGroup(group); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetDomainGroup(group.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateDomain(domain.Domain{
		ID: "grouped-domain", Hostname: "prod.example.com", Port: 443, SNI: "prod.example.com",
		GroupID: group.ID, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	stored, err := store.GetDomain("grouped-domain")
	if err != nil {
		t.Fatal(err)
	}
	if stored.GroupID != group.ID {
		t.Fatalf("domain group ID=%q, want %q", stored.GroupID, group.ID)
	}

	groups, err := store.ListDomainGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].Name != group.Name {
		t.Fatalf("unexpected domain groups: %#v", groups)
	}
	group.Name, group.Description, group.UpdatedAt = "Production Sites", "Customer-facing services", now.Add(time.Minute)
	if err := store.UpdateDomainGroup(group); err != nil {
		t.Fatal(err)
	}
	updated, err := store.GetDomainGroup(group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != group.Name || updated.Description != group.Description {
		t.Fatalf("domain group was not updated: %#v", updated)
	}

	if err := store.SetDomainGroup("grouped-domain", ""); err != nil {
		t.Fatal(err)
	}
	stored, err = store.GetDomain("grouped-domain")
	if err != nil {
		t.Fatal(err)
	}
	if stored.GroupID != "" {
		t.Fatalf("domain should be ungrouped, got group ID %q", stored.GroupID)
	}
	if err := store.SetDomainGroup("grouped-domain", group.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteDomainGroup(group.ID); err != nil {
		t.Fatal(err)
	}
	stored, err = store.GetDomain("grouped-domain")
	if err != nil {
		t.Fatalf("deleting a group must retain its domains: %v", err)
	}
	if stored.GroupID != "" {
		t.Fatalf("deleting a group should leave its domains ungrouped, got %q", stored.GroupID)
	}
	if _, err := store.GetDomainGroup(group.ID); err != sql.ErrNoRows {
		t.Fatalf("deleted group lookup error=%v, want sql.ErrNoRows", err)
	}
	if err := store.DeleteDomainGroup(group.ID); err != sql.ErrNoRows {
		t.Fatalf("delete missing group error=%v, want sql.ErrNoRows", err)
	}
}

func TestOpenMigratesLegacyDomainsToUngrouped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-domains.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE domains (
		id TEXT PRIMARY KEY, hostname TEXT NOT NULL, port INTEGER NOT NULL, sni TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'pending', last_probe_at TEXT, last_error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
		UNIQUE(hostname, port, sni)
	)`)
	if err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	created := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err = legacy.Exec("INSERT INTO domains(id,hostname,port,sni,status,created_at) VALUES(?,?,?,?,?,?)",
		"legacy-domain", "legacy.example.com", 443, "legacy.example.com", "active", created); err != nil {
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
	item, err := store.GetDomain("legacy-domain")
	if err != nil {
		t.Fatal(err)
	}
	if item.GroupID != "" || item.Hostname != "legacy.example.com" || item.Status != "active" {
		t.Fatalf("legacy domain was not preserved as ungrouped: %#v", item)
	}
}
