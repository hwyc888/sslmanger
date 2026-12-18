package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	_ "modernc.org/sqlite"
)

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	for _, pragma := range []string{"PRAGMA journal_mode=WAL", "PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000"} {
		if _, err = db.Exec(pragma); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err = migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func migrate(db *sql.DB) error {
	_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS domain_groups (
 id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
 description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS domains (
 id TEXT PRIMARY KEY, hostname TEXT NOT NULL, port INTEGER NOT NULL, sni TEXT NOT NULL,
 group_id TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'pending', last_probe_at TEXT, last_error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
 UNIQUE(hostname, port, sni)
);
CREATE TABLE IF NOT EXISTS certificates (
 id TEXT PRIMARY KEY, domain_id TEXT NOT NULL REFERENCES domains(id), subject TEXT NOT NULL, issuer TEXT NOT NULL,
 serial_number TEXT NOT NULL, fingerprint_sha256 TEXT NOT NULL, dns_names_json TEXT NOT NULL,
 not_before TEXT NOT NULL, not_after TEXT NOT NULL, chain_length INTEGER NOT NULL, chain_valid INTEGER NOT NULL,
 chain_error TEXT NOT NULL DEFAULT '', discovered_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_certificates_domain ON certificates(domain_id, discovered_at DESC);
CREATE TABLE IF NOT EXISTS jobs (
 id TEXT PRIMARY KEY, domain_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, status TEXT NOT NULL,
 result_json TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, os TEXT NOT NULL, arch TEXT NOT NULL, version TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL, last_seen TEXT NOT NULL, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tasks (
 id TEXT PRIMARY KEY,
 agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
 kind TEXT NOT NULL,
 payload_json TEXT NOT NULL DEFAULT '{}',
 signature TEXT NOT NULL DEFAULT '',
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
);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_claim ON agent_tasks(agent_id,status,lease_expires_at_ns,created_at);
CREATE INDEX IF NOT EXISTS idx_agent_tasks_created ON agent_tasks(created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_tasks_one_active_upgrade
 ON agent_tasks(agent_id) WHERE kind='agent.upgrade' AND status IN ('queued','leased');
CREATE TABLE IF NOT EXISTS agent_task_retries (
 original_task_id TEXT PRIMARY KEY REFERENCES agent_tasks(id) ON DELETE CASCADE,
 retry_task_id TEXT NOT NULL UNIQUE REFERENCES agent_tasks(id) ON DELETE CASCADE,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL,
 result TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_tokens (
 id TEXT PRIMARY KEY, name TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('operator','viewer')),
 token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
 expires_at TEXT NOT NULL DEFAULT '', last_used_at TEXT NOT NULL DEFAULT '',
 revoked_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_access_tokens_active ON access_tokens(revoked_at,expires_at);
CREATE TABLE IF NOT EXISTS access_token_scopes (
 token_id TEXT NOT NULL REFERENCES access_tokens(id) ON DELETE CASCADE,
 scope_type TEXT NOT NULL CHECK(scope_type IN ('agent','certificate','domain')),
 resource_id TEXT NOT NULL,
 PRIMARY KEY(token_id,scope_type,resource_id)
);
CREATE INDEX IF NOT EXISTS idx_access_token_scopes_lookup ON access_token_scopes(token_id,scope_type,resource_id);

CREATE TABLE IF NOT EXISTS approval_requests (
 id TEXT PRIMARY KEY,
 action TEXT NOT NULL,
 target_id TEXT NOT NULL DEFAULT '',
 resource TEXT NOT NULL,
 summary TEXT NOT NULL,
 requester_id TEXT NOT NULL,
 requester_name TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL CHECK(status IN ('pending','processing','approved','rejected','expired','failed')),
 created_at TEXT NOT NULL,
 expires_at TEXT NOT NULL,
 reviewed_by TEXT NOT NULL DEFAULT '',
 reviewed_at TEXT NOT NULL DEFAULT '',
 review_comment TEXT NOT NULL DEFAULT '',
 result_id TEXT NOT NULL DEFAULT '',
 error TEXT NOT NULL DEFAULT '',
 payload_encrypted BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approval_requests_status_created ON approval_requests(status,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approval_requests_requester ON approval_requests(requester_id,created_at DESC);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
 id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL,
 used_at TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS acme_accounts (
 id TEXT PRIMARY KEY, ca_url TEXT NOT NULL, email TEXT NOT NULL, eab_kid TEXT NOT NULL DEFAULT '',
 private_key_encrypted BLOB NOT NULL, registration_json BLOB NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(ca_url,email,eab_kid)
);
CREATE TABLE IF NOT EXISTS custom_acme_providers (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, directory_url TEXT NOT NULL UNIQUE,
 eab_required INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS managed_certificates (
 id TEXT PRIMARY KEY, domains_json TEXT NOT NULL, ca TEXT NOT NULL, email TEXT NOT NULL,
 eab_kid TEXT NOT NULL DEFAULT '', challenge TEXT NOT NULL, dns_provider TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL, issuer TEXT NOT NULL,
 serial_number TEXT NOT NULL, fingerprint_sha256 TEXT NOT NULL, not_before TEXT NOT NULL, not_after TEXT NOT NULL,
 status TEXT NOT NULL, last_issued_at TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 certificate_pem BLOB NOT NULL, issuer_pem BLOB NOT NULL, private_key_encrypted BLOB NOT NULL,
 dns_credential_encrypted BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_managed_certificates_expiry ON managed_certificates(not_after);

CREATE TABLE IF NOT EXISTS managed_certificate_versions (
 id TEXT PRIMARY KEY,
 certificate_id TEXT NOT NULL REFERENCES managed_certificates(id) ON DELETE CASCADE,
 version_number INTEGER NOT NULL,
 snapshot_json TEXT NOT NULL,
 certificate_pem BLOB NOT NULL,
 issuer_pem BLOB NOT NULL,
 private_key_encrypted BLOB NOT NULL,
 dns_credential_encrypted BLOB NOT NULL,
 replaced_at TEXT NOT NULL,
 UNIQUE(certificate_id,version_number)
);
CREATE INDEX IF NOT EXISTS idx_managed_certificate_versions_certificate
 ON managed_certificate_versions(certificate_id,version_number DESC);

CREATE TABLE IF NOT EXISTS certificate_renewal_policies (
 certificate_id TEXT PRIMARY KEY REFERENCES managed_certificates(id) ON DELETE CASCADE,
 enabled INTEGER NOT NULL DEFAULT 0,
 renew_before_days INTEGER NOT NULL DEFAULT 30 CHECK(renew_before_days BETWEEN 1 AND 90),
 auto_deploy INTEGER NOT NULL DEFAULT 0,
 agent_id TEXT NOT NULL DEFAULT '',
 server_name TEXT NOT NULL DEFAULT '',
 verify_address TEXT NOT NULL DEFAULT '127.0.0.1',
 verify_port INTEGER NOT NULL DEFAULT 443,
 consecutive_failures INTEGER NOT NULL DEFAULT 0,
 next_attempt_at TEXT NOT NULL DEFAULT '',
 last_attempt_at TEXT NOT NULL DEFAULT '',
 last_success_at TEXT NOT NULL DEFAULT '',
 last_error TEXT NOT NULL DEFAULT '',
 lease_until TEXT NOT NULL DEFAULT '',
 updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_renewal_policy_enabled ON certificate_renewal_policies(enabled,next_attempt_at,lease_until);

CREATE TABLE IF NOT EXISTS certificate_renewal_deployment_targets (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 certificate_id TEXT NOT NULL REFERENCES certificate_renewal_policies(certificate_id) ON DELETE CASCADE,
 position INTEGER NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('nginx','iis')),
 agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
 site_name TEXT NOT NULL DEFAULT '',
 server_name TEXT NOT NULL,
 https_port INTEGER NOT NULL DEFAULT 443,
 verify_address TEXT NOT NULL DEFAULT '127.0.0.1',
 verify_port INTEGER NOT NULL DEFAULT 443,
 UNIQUE(certificate_id,position)
);
CREATE INDEX IF NOT EXISTS idx_renewal_deployment_targets_certificate ON certificate_renewal_deployment_targets(certificate_id,position);

CREATE TABLE IF NOT EXISTS notification_settings (
 id INTEGER PRIMARY KEY CHECK(id=1),
 config_encrypted BLOB NOT NULL,
 updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notification_events (
 id TEXT PRIMARY KEY,
 certificate_id TEXT NOT NULL REFERENCES managed_certificates(id) ON DELETE CASCADE,
 fingerprint_sha256 TEXT NOT NULL,
 event_key TEXT NOT NULL,
 event_type TEXT NOT NULL,
 payload_json TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','sending','sent','failed')),
 attempts INTEGER NOT NULL DEFAULT 0,
 next_attempt_at TEXT NOT NULL,
 last_error TEXT NOT NULL DEFAULT '',
 lease_until TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL,
 sent_at TEXT,
 UNIQUE(certificate_id,fingerprint_sha256,event_key)
);
CREATE INDEX IF NOT EXISTS idx_notification_events_pending ON notification_events(status,next_attempt_at,created_at);
`)
	if err != nil {
		return err
	}
	if _, err := db.Exec(`
CREATE TRIGGER IF NOT EXISTS audit_logs_immutable_update
BEFORE UPDATE ON audit_logs
BEGIN
	SELECT RAISE(ABORT, 'audit log entries are immutable');
END;
`); err != nil {
		return err
	}
	if _, err := db.Exec(`
CREATE TRIGGER IF NOT EXISTS audit_logs_prevent_replace
BEFORE INSERT ON audit_logs
WHEN EXISTS (SELECT 1 FROM audit_logs WHERE id=NEW.id)
BEGIN
	SELECT RAISE(ABORT, 'audit log entries are immutable');
END;
`); err != nil {
		return err
	}
	if _, err := db.Exec(`
CREATE TRIGGER IF NOT EXISTS audit_logs_immutable_delete
BEFORE DELETE ON audit_logs
BEGIN
	SELECT RAISE(ABORT, 'audit log entries are immutable');
END;
`); err != nil {
		return err
	}
	if err := migrateDomainGroups(db); err != nil {
		return err
	}
	if err := migrateAccessTokenScopeTypes(db); err != nil {
		return err
	}
	if err := migrateACMEAccountEABScope(db); err != nil {
		return err
	}
	if err := migrateManagedCertificateEABKid(db); err != nil {
		return err
	}
	return migrateAgentTaskSignatures(db)
}

func migrateACMEAccountEABScope(db *sql.DB) error {
	var schema string
	if err := db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='acme_accounts'").Scan(&schema); err != nil {
		return err
	}
	normalized := strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "").Replace(strings.ToLower(schema))
	if strings.Contains(normalized, "unique(ca_url,email,eab_kid)") {
		return nil
	}

	hasEABKid, err := tableHasColumn(db, "acme_accounts", "eab_kid")
	if err != nil {
		return err
	}
	eabKidSelect := "''"
	if hasEABKid {
		eabKidSelect = "eab_kid"
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("ALTER TABLE acme_accounts RENAME TO acme_accounts_legacy_eab_scope"); err != nil {
		return err
	}
	if _, err = tx.Exec(`CREATE TABLE acme_accounts (
 id TEXT PRIMARY KEY, ca_url TEXT NOT NULL, email TEXT NOT NULL, eab_kid TEXT NOT NULL DEFAULT '',
 private_key_encrypted BLOB NOT NULL, registration_json BLOB NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(ca_url,email,eab_kid)
)`); err != nil {
		return err
	}
	copySQL := "INSERT INTO acme_accounts(id,ca_url,email,eab_kid,private_key_encrypted,registration_json,updated_at) " +
		"SELECT id,ca_url,email," + eabKidSelect + ",private_key_encrypted,registration_json,updated_at FROM acme_accounts_legacy_eab_scope"
	if _, err = tx.Exec(copySQL); err != nil {
		return err
	}
	if _, err = tx.Exec("DROP TABLE acme_accounts_legacy_eab_scope"); err != nil {
		return err
	}
	return tx.Commit()
}

func migrateManagedCertificateEABKid(db *sql.DB) error {
	hasEABKid, err := tableHasColumn(db, "managed_certificates", "eab_kid")
	if err != nil {
		return err
	}
	if hasEABKid {
		return nil
	}
	_, err = db.Exec("ALTER TABLE managed_certificates ADD COLUMN eab_kid TEXT NOT NULL DEFAULT ''")
	return err
}

func tableHasColumn(db *sql.DB, tableName, columnName string) (bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + tableName + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return false, err
		}
		if name == columnName {
			return true, nil
		}
	}
	return false, rows.Err()
}

func migrateDomainGroups(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(domains)")
	if err != nil {
		return err
	}
	hasGroupID := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return err
		}
		if name == "group_id" {
			hasGroupID = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !hasGroupID {
		if _, err := db.Exec("ALTER TABLE domains ADD COLUMN group_id TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	_, err = db.Exec("CREATE INDEX IF NOT EXISTS idx_domains_group ON domains(group_id)")
	return err
}

func migrateAgentTaskSignatures(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(agent_tasks)")
	if err != nil {
		return err
	}
	hasSignature := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return err
		}
		if name == "signature" {
			hasSignature = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if hasSignature {
		return nil
	}
	_, err = db.Exec("ALTER TABLE agent_tasks ADD COLUMN signature TEXT NOT NULL DEFAULT ''")
	return err
}

func migrateAccessTokenScopeTypes(db *sql.DB) error {
	var schema string
	err := db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='access_token_scopes'").Scan(&schema)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(schema), "'domain'") {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("ALTER TABLE access_token_scopes RENAME TO access_token_scopes_legacy"); err != nil {
		return err
	}
	if _, err = tx.Exec("CREATE TABLE access_token_scopes (token_id TEXT NOT NULL REFERENCES access_tokens(id) ON DELETE CASCADE, scope_type TEXT NOT NULL CHECK(scope_type IN ('agent','certificate','domain')), resource_id TEXT NOT NULL, PRIMARY KEY(token_id,scope_type,resource_id))"); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO access_token_scopes(token_id,scope_type,resource_id) SELECT token_id,scope_type,resource_id FROM access_token_scopes_legacy"); err != nil {
		return err
	}
	if _, err = tx.Exec("DROP TABLE access_token_scopes_legacy"); err != nil {
		return err
	}
	if _, err = tx.Exec("CREATE INDEX IF NOT EXISTS idx_access_token_scopes_lookup ON access_token_scopes(token_id,scope_type,resource_id)"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CreateDomain(d domain.Domain) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if d.GroupID != "" {
		var groupID string
		if err = tx.QueryRow("SELECT id FROM domain_groups WHERE id=?", d.GroupID).Scan(&groupID); err != nil {
			return err
		}
	}
	_, err = tx.Exec(`INSERT INTO domains(id,hostname,port,sni,group_id,status,created_at) VALUES(?,?,?,?,?,?,?)`,
		d.ID, d.Hostname, d.Port, d.SNI, d.GroupID, "pending", d.CreatedAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("create domain: %w", err)
	}
	return tx.Commit()
}

func (s *Store) CreateDomainGroup(group domain.DomainGroup) error {
	now := group.CreatedAt.UTC().Format(time.RFC3339Nano)
	updated := group.UpdatedAt
	if updated.IsZero() {
		updated = group.CreatedAt
	}
	_, err := s.db.Exec(`INSERT INTO domain_groups(id,name,description,created_at,updated_at) VALUES(?,?,?,?,?)`,
		group.ID, group.Name, group.Description, now, updated.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) ListDomainGroups() ([]domain.DomainGroup, error) {
	rows, err := s.db.Query(`SELECT id,name,description,created_at,updated_at FROM domain_groups ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.DomainGroup, 0)
	for rows.Next() {
		var item domain.DomainGroup
		var created, updated string
		if err := rows.Scan(&item.ID, &item.Name, &item.Description, &created, &updated); err != nil {
			return nil, err
		}
		item.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		item.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) GetDomainGroup(id string) (domain.DomainGroup, error) {
	var item domain.DomainGroup
	var created, updated string
	err := s.db.QueryRow(`SELECT id,name,description,created_at,updated_at FROM domain_groups WHERE id=?`, id).
		Scan(&item.ID, &item.Name, &item.Description, &created, &updated)
	if err != nil {
		return item, err
	}
	item.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	item.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return item, nil
}

func (s *Store) UpdateDomainGroup(group domain.DomainGroup) error {
	result, err := s.db.Exec(`UPDATE domain_groups SET name=?,description=?,updated_at=? WHERE id=?`,
		group.Name, group.Description, group.UpdatedAt.UTC().Format(time.RFC3339Nano), group.ID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteDomainGroup(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE domains SET group_id='' WHERE group_id=?", id); err != nil {
		return err
	}
	result, err := tx.Exec("DELETE FROM domain_groups WHERE id=?", id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (s *Store) SetDomainGroup(domainID, groupID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if groupID != "" {
		var found string
		if err = tx.QueryRow("SELECT id FROM domain_groups WHERE id=?", groupID).Scan(&found); err != nil {
			return err
		}
	}
	result, err := tx.Exec("UPDATE domains SET group_id=? WHERE id=?", groupID, domainID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (s *Store) CreateDomainsAndJobs(domains []domain.Domain, jobs []domain.Job) error {
	if len(domains) == 0 || len(domains) != len(jobs) {
		return fmt.Errorf("matching non-empty domain and job lists are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for index, item := range domains {
		if item.ID == "" || jobs[index].DomainID != item.ID {
			return fmt.Errorf("domain and probe job IDs do not match")
		}
		if item.GroupID != "" {
			var groupID string
			if err = tx.QueryRow("SELECT id FROM domain_groups WHERE id=?", item.GroupID).Scan(&groupID); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`INSERT INTO domains(id,hostname,port,sni,group_id,status,created_at) VALUES(?,?,?,?,?,?,?)`,
			item.ID, item.Hostname, item.Port, item.SNI, item.GroupID, "pending", item.CreatedAt.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return fmt.Errorf("create imported domain: %w", err)
		}
		if err = insertJob(tx, jobs[index]); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListDomains() ([]domain.Domain, error) {
	rows, err := s.db.Query(`SELECT id,hostname,port,sni,group_id,status,last_probe_at,last_error,created_at FROM domains ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.Domain, 0)
	for rows.Next() {
		var d domain.Domain
		var probe sql.NullString
		var created string
		if err := rows.Scan(&d.ID, &d.Hostname, &d.Port, &d.SNI, &d.GroupID, &d.Status, &probe, &d.LastError, &created); err != nil {
			return nil, err
		}
		d.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if probe.Valid {
			v, _ := time.Parse(time.RFC3339Nano, probe.String)
			d.LastProbeAt = &v
		}
		items = append(items, d)
	}
	return items, rows.Err()
}

func (s *Store) GetDomain(id string) (domain.Domain, error) {
	var d domain.Domain
	var probe sql.NullString
	var created string
	err := s.db.QueryRow(`SELECT id,hostname,port,sni,group_id,status,last_probe_at,last_error,created_at FROM domains WHERE id=?`, id).
		Scan(&d.ID, &d.Hostname, &d.Port, &d.SNI, &d.GroupID, &d.Status, &probe, &d.LastError, &created)
	if err != nil {
		return d, err
	}
	d.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if probe.Valid {
		v, _ := time.Parse(time.RFC3339Nano, probe.String)
		d.LastProbeAt = &v
	}
	return d, nil
}

func (s *Store) UpdateDomain(d domain.Domain) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if d.GroupID != "" {
		var groupID string
		if err = tx.QueryRow("SELECT id FROM domain_groups WHERE id=?", d.GroupID).Scan(&groupID); err != nil {
			return err
		}
	}
	result, err := tx.Exec(`UPDATE domains
		SET hostname=?,port=?,sni=?,group_id=?,status='pending',last_probe_at=NULL,last_error=''
		WHERE id=?`, d.Hostname, d.Port, d.SNI, d.GroupID, d.ID)
	if err != nil {
		return fmt.Errorf("update domain: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (s *Store) DeleteDomain(id string) error {
	return s.DeleteDomains([]string{id})
}

func (s *Store) DeleteDomains(ids []string) error {
	if len(ids) == 0 {
		return fmt.Errorf("at least one domain ID is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("domain ID cannot be empty")
		}
		if _, err = tx.Exec("DELETE FROM certificates WHERE domain_id=?", id); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM jobs WHERE domain_id=?", id); err != nil {
			return err
		}
		result, execErr := tx.Exec("DELETE FROM domains WHERE id=?", id)
		if execErr != nil {
			return execErr
		}
		rows, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		if rows == 0 {
			return sql.ErrNoRows
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateDomainsAndCreateJobs(items []domain.Domain, jobs []domain.Job) error {
	if len(items) == 0 || len(items) != len(jobs) {
		return fmt.Errorf("matching non-empty domain and job lists are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for i, item := range items {
		if item.ID == "" || jobs[i].DomainID != item.ID {
			return fmt.Errorf("domain and probe job IDs do not match")
		}
		if item.GroupID != "" {
			var groupID string
			if err = tx.QueryRow("SELECT id FROM domain_groups WHERE id=?", item.GroupID).Scan(&groupID); err != nil {
				return err
			}
		}
		result, execErr := tx.Exec(`UPDATE domains
			SET hostname=?,port=?,sni=?,group_id=?,status='pending',last_probe_at=NULL,last_error=''
			WHERE id=?`, item.Hostname, item.Port, item.SNI, item.GroupID, item.ID)
		if execErr != nil {
			return fmt.Errorf("update domain: %w", execErr)
		}
		rows, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		if rows == 0 {
			return sql.ErrNoRows
		}
		if err = insertJob(tx, jobs[i]); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) CreateJobs(jobs []domain.Job) error {
	if len(jobs) == 0 {
		return fmt.Errorf("at least one probe job is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, job := range jobs {
		if err = insertJob(tx, job); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func insertJob(tx *sql.Tx, job domain.Job) error {
	_, err := tx.Exec(`INSERT INTO jobs(id,domain_id,kind,status,created_at,updated_at) VALUES(?,?,?,?,?,?)`,
		job.ID, job.DomainID, job.Kind, job.Status,
		job.CreatedAt.UTC().Format(time.RFC3339Nano), job.UpdatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) SaveProbe(domainID string, cert domain.Certificate) error {
	certJSON, err := json.Marshal(cert.DNSNames)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO certificates(id,domain_id,subject,issuer,serial_number,fingerprint_sha256,dns_names_json,not_before,not_after,chain_length,chain_valid,chain_error,discovered_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		cert.ID, domainID, cert.Subject, cert.Issuer, cert.SerialNumber, cert.FingerprintSHA256, string(certJSON), cert.NotBefore.UTC().Format(time.RFC3339Nano), cert.NotAfter.UTC().Format(time.RFC3339Nano), cert.ChainLength, boolInt(cert.ChainValid), cert.ChainError, cert.DiscoveredAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE domains SET status='active',last_probe_at=?,last_error='' WHERE id=?`, time.Now().UTC().Format(time.RFC3339Nano), domainID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) MarkProbeError(domainID, message string) error {
	_, err := s.db.Exec(`UPDATE domains SET status='error',last_probe_at=?,last_error=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339Nano), message, domainID)
	return err
}

func (s *Store) ListCertificates() ([]domain.Certificate, error) {
	rows, err := s.db.Query(`SELECT c.id,c.domain_id,d.hostname,c.subject,c.issuer,c.serial_number,c.fingerprint_sha256,c.dns_names_json,c.not_before,c.not_after,c.chain_length,c.chain_valid,c.chain_error,c.discovered_at FROM certificates c JOIN domains d ON d.id=c.domain_id ORDER BY c.discovered_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.Certificate, 0)
	for rows.Next() {
		var c domain.Certificate
		var names, nb, na, at string
		var valid int
		if err := rows.Scan(&c.ID, &c.DomainID, &c.Hostname, &c.Subject, &c.Issuer, &c.SerialNumber, &c.FingerprintSHA256, &names, &nb, &na, &c.ChainLength, &valid, &c.ChainError, &at); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(names), &c.DNSNames)
		c.NotBefore, _ = time.Parse(time.RFC3339Nano, nb)
		c.NotAfter, _ = time.Parse(time.RFC3339Nano, na)
		c.DiscoveredAt, _ = time.Parse(time.RFC3339Nano, at)
		c.ChainValid = valid == 1
		items = append(items, c)
	}
	return items, rows.Err()
}

func (s *Store) CreateJob(j domain.Job) error {
	return s.CreateJobs([]domain.Job{j})
}

func (s *Store) UpdateJob(j domain.Job) error {
	var result string
	if j.Result != nil {
		b, err := json.Marshal(j.Result)
		if err != nil {
			return err
		}
		result = string(b)
	}
	_, err := s.db.Exec(`UPDATE jobs SET status=?,result_json=?,error=?,updated_at=? WHERE id=?`, j.Status, result, j.Error, j.UpdatedAt.UTC().Format(time.RFC3339Nano), j.ID)
	return err
}

func (s *Store) GetJob(id string) (domain.Job, error) {
	var j domain.Job
	var result, created, updated string
	err := s.db.QueryRow(`SELECT id,domain_id,kind,status,result_json,error,created_at,updated_at FROM jobs WHERE id=?`, id).Scan(&j.ID, &j.DomainID, &j.Kind, &j.Status, &result, &j.Error, &created, &updated)
	if err != nil {
		return j, err
	}
	j.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	j.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	if result != "" {
		var v any
		if json.Unmarshal([]byte(result), &v) == nil {
			j.Result = v
		}
	}
	return j, nil
}

func (s *Store) CreateAgent(a domain.Agent) error {
	_, err := s.db.Exec(`INSERT INTO agents(id,name,os,arch,version,status,last_seen,created_at) VALUES(?,?,?,?,?,?,?,?)`, a.ID, a.Name, a.OS, a.Arch, a.Version, "online", a.LastSeen.UTC().Format(time.RFC3339Nano), a.CreatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) TouchAgent(id, version string) error {
	_, err := s.db.Exec(`UPDATE agents SET status='online',version=?,last_seen=? WHERE id=?`, version, time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}

func (s *Store) GetAgent(id string) (domain.Agent, error) {
	var a domain.Agent
	var seen, created string
	err := s.db.QueryRow(`SELECT id,name,os,arch,version,status,last_seen,created_at FROM agents WHERE id=?`, id).Scan(&a.ID, &a.Name, &a.OS, &a.Arch, &a.Version, &a.Status, &seen, &created)
	if err != nil {
		return a, err
	}
	a.LastSeen, _ = time.Parse(time.RFC3339Nano, seen)
	a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return a, nil
}

func (s *Store) ListAgents() ([]domain.Agent, error) {
	rows, err := s.db.Query(`SELECT id,name,os,arch,version,status,last_seen,created_at FROM agents ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.Agent, 0)
	for rows.Next() {
		var a domain.Agent
		var seen, created string
		if err := rows.Scan(&a.ID, &a.Name, &a.OS, &a.Arch, &a.Version, &a.Status, &seen, &created); err != nil {
			return nil, err
		}
		a.LastSeen, _ = time.Parse(time.RFC3339Nano, seen)
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		items = append(items, a)
	}
	return items, rows.Err()
}

func (s *Store) AddEnrollmentToken(id, tokenHash string, expiresAt time.Time) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO enrollment_tokens(id,token_hash,expires_at,created_at) VALUES(?,?,?,?)`, id, tokenHash, expiresAt.UTC().Format(time.RFC3339Nano), time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) ConsumeEnrollmentToken(tokenHash string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var id, expires string
	var used sql.NullString
	err = tx.QueryRow(`SELECT id,expires_at,used_at FROM enrollment_tokens WHERE token_hash=?`, tokenHash).Scan(&id, &expires, &used)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	expiresAt, parseErr := time.Parse(time.RFC3339Nano, expires)
	if parseErr != nil || used.Valid || time.Now().UTC().After(expiresAt) {
		return false, nil
	}
	result, err := tx.Exec(`UPDATE enrollment_tokens SET used_at=? WHERE id=? AND used_at IS NULL`, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if affected != 1 {
		return false, nil
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
