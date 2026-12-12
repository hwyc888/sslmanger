package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func (s *Store) GetRenewalPolicies() ([]domain.RenewalPolicy, error) {
	rows, err := s.db.Query(`SELECT c.id,
COALESCE(p.enabled,0),COALESCE(p.renew_before_days,30),COALESCE(p.auto_deploy,0),
COALESCE(p.agent_id,''),COALESCE(p.server_name,''),COALESCE(p.verify_address,''),COALESCE(p.verify_port,443),
COALESCE(p.consecutive_failures,0),COALESCE(p.next_attempt_at,''),COALESCE(p.last_attempt_at,''),
COALESCE(p.last_success_at,''),COALESCE(p.last_error,''),COALESCE(p.updated_at,c.updated_at)
FROM managed_certificates c
LEFT JOIN certificate_renewal_policies p ON p.certificate_id=c.id
ORDER BY c.not_after ASC`)
	if err != nil {
		return nil, err
	}
	items := make([]domain.RenewalPolicy, 0)
	for rows.Next() {
		var item domain.RenewalPolicy
		var enabled, autoDeploy int
		var nextAttempt, lastAttempt, lastSuccess, updated string
		if err = rows.Scan(&item.CertificateID, &enabled, &item.RenewBeforeDays, &autoDeploy,
			&item.AgentID, &item.ServerName, &item.VerifyAddress, &item.VerifyPort,
			&item.ConsecutiveFailures, &nextAttempt, &lastAttempt, &lastSuccess, &item.LastError, &updated); err != nil {
			rows.Close()
			return nil, err
		}
		item.Enabled = enabled == 1
		item.AutoDeploy = autoDeploy == 1
		item.NextAttemptAt = parseOptionalTime(nextAttempt)
		item.LastAttemptAt = parseOptionalTime(lastAttempt)
		item.LastSuccessAt = parseOptionalTime(lastSuccess)
		item.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	for i := range items {
		targets, targetErr := s.GetRenewalDeploymentTargets(items[i].CertificateID)
		if targetErr != nil {
			return nil, targetErr
		}
		items[i].DeploymentTargets = targets
		if len(targets) > 0 {
			items[i].AutoDeploy = true
		}
	}
	return items, nil
}

func (s *Store) GetRenewalDeploymentTargets(certificateID string) ([]domain.DeploymentTarget, error) {
	rows, err := s.db.Query(`SELECT kind,agent_id,site_name,server_name,https_port,verify_address,verify_port
FROM certificate_renewal_deployment_targets WHERE certificate_id=? ORDER BY position ASC`, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.DeploymentTarget, 0)
	for rows.Next() {
		var item domain.DeploymentTarget
		if err := rows.Scan(&item.Kind, &item.AgentID, &item.SiteName, &item.ServerName,
			&item.HTTPSPort, &item.VerifyAddress, &item.VerifyPort); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) SaveRenewalPolicy(item domain.RenewalPolicy) error {
	if item.CertificateID == "" {
		return errors.New("certificate ID is required")
	}
	if item.RenewBeforeDays == 0 {
		item.RenewBeforeDays = 30
	}
	if len(item.DeploymentTargets) > 10 {
		return errors.New("at most 10 deployment targets are allowed")
	}
	enabled, autoDeploy := 0, 0
	if item.Enabled { enabled = 1 }
	if item.AutoDeploy || len(item.DeploymentTargets) > 0 { autoDeploy = 1 }
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil { return err }
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO certificate_renewal_policies(
 certificate_id,enabled,renew_before_days,auto_deploy,agent_id,server_name,verify_address,verify_port,
 consecutive_failures,next_attempt_at,last_attempt_at,last_success_at,last_error,lease_until,updated_at)
VALUES(?,?,?,?,?,?,?, ?,0,'','','','','',?)
ON CONFLICT(certificate_id) DO UPDATE SET enabled=excluded.enabled,
 renew_before_days=excluded.renew_before_days,auto_deploy=excluded.auto_deploy,
 agent_id=excluded.agent_id,server_name=excluded.server_name,
 verify_address=excluded.verify_address,verify_port=excluded.verify_port,updated_at=excluded.updated_at`,
		item.CertificateID, enabled, item.RenewBeforeDays, autoDeploy, item.AgentID, item.ServerName,
		item.VerifyAddress, item.VerifyPort, now)
	if err != nil { return err }
	if _, err = tx.Exec("DELETE FROM certificate_renewal_deployment_targets WHERE certificate_id=?", item.CertificateID); err != nil {
		return err
	}
	for i, target := range item.DeploymentTargets {
		if (target.Kind != "nginx" && target.Kind != "iis") || target.AgentID == "" || target.ServerName == "" {
			return errors.New("deployment target kind, Agent and server name are required")
		}
		if target.VerifyPort < 1 || target.VerifyPort > 65535 || target.HTTPSPort < 1 || target.HTTPSPort > 65535 {
			return errors.New("deployment target ports must be between 1 and 65535")
		}
		if target.Kind == "iis" && target.SiteName == "" {
			return errors.New("IIS deployment target site name is required")
		}
		_, err = tx.Exec(`INSERT INTO certificate_renewal_deployment_targets(
 certificate_id,position,kind,agent_id,site_name,server_name,https_port,verify_address,verify_port)
VALUES(?,?,?,?,?,?,?,?,?)`, item.CertificateID, i, target.Kind, target.AgentID, target.SiteName,
			target.ServerName, target.HTTPSPort, target.VerifyAddress, target.VerifyPort)
		if err != nil { return err }
	}
	return tx.Commit()
}

func (s *Store) ClaimDueRenewals(now time.Time, lease time.Duration, limit int) ([]domain.RenewalCandidate, error) {
	if lease <= 0 {
		lease = 20 * time.Minute
	}
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	now = now.UTC()
	nowText := now.Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT p.certificate_id,p.renew_before_days,p.auto_deploy,p.agent_id,
p.server_name,p.verify_address,p.verify_port,p.consecutive_failures
FROM certificate_renewal_policies p
JOIN managed_certificates c ON c.id=p.certificate_id
WHERE p.enabled=1 AND c.ca<>'manual' AND c.status='active'
AND julianday(c.not_after)<=julianday(?) + p.renew_before_days
AND (p.lease_until='' OR julianday(p.lease_until)<=julianday(?))
AND (p.next_attempt_at='' OR julianday(p.next_attempt_at)<=julianday(?))
ORDER BY c.not_after ASC LIMIT ?`, nowText, nowText, nowText, limit)
	if err != nil {
		return nil, err
	}
	items := make([]domain.RenewalCandidate, 0)
	for rows.Next() {
		var item domain.RenewalCandidate
		var autoDeploy int
		if err = rows.Scan(&item.CertificateID, &item.RenewBeforeDays, &autoDeploy, &item.AgentID,
			&item.ServerName, &item.VerifyAddress, &item.VerifyPort, &item.ConsecutiveFailures); err != nil {
			rows.Close()
			return nil, err
		}
		item.AutoDeploy = autoDeploy == 1
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	leaseUntil := now.Add(lease).Format(time.RFC3339Nano)
	claimed := make([]domain.RenewalCandidate, 0, len(items))
	for _, item := range items {
		result, updateErr := tx.Exec(`UPDATE certificate_renewal_policies
SET lease_until=?,last_attempt_at=?,updated_at=?
WHERE certificate_id=? AND enabled=1 AND (lease_until='' OR julianday(lease_until)<=julianday(?))
AND (next_attempt_at='' OR julianday(next_attempt_at)<=julianday(?))`,
			leaseUntil, nowText, nowText, item.CertificateID, nowText, nowText)
		if updateErr != nil {
			return nil, updateErr
		}
		affected, affectedErr := result.RowsAffected()
		if affectedErr != nil {
			return nil, affectedErr
		}
		if affected == 1 {
			claimed = append(claimed, item)
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (s *Store) FinishRenewal(certificateID string, success bool, now time.Time, retryAfter time.Duration, message string) error {
	now = now.UTC()
	nowText := now.Format(time.RFC3339Nano)
	if success {
		_, err := s.db.Exec(`UPDATE certificate_renewal_policies
SET lease_until='',next_attempt_at='',consecutive_failures=0,last_success_at=?,last_error='',updated_at=?
WHERE certificate_id=?`, nowText, nowText, certificateID)
		return err
	}
	if retryAfter <= 0 {
		retryAfter = time.Hour
	}
	next := now.Add(retryAfter).Format(time.RFC3339Nano)
	_, err := s.db.Exec(`UPDATE certificate_renewal_policies
SET lease_until='',next_attempt_at=?,consecutive_failures=consecutive_failures+1,
last_error=?,updated_at=? WHERE certificate_id=?`, next, message, nowText, certificateID)
	return err
}

func (s *Store) SaveNotificationSettings(encrypted []byte, updatedAt time.Time) error {
	if len(encrypted) == 0 {
		return errors.New("encrypted notification settings are required")
	}
	_, err := s.db.Exec(`INSERT INTO notification_settings(id,config_encrypted,updated_at)
VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET config_encrypted=excluded.config_encrypted,updated_at=excluded.updated_at`,
		encrypted, updatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) GetNotificationSettings() ([]byte, error) {
	var encrypted []byte
	err := s.db.QueryRow("SELECT config_encrypted FROM notification_settings WHERE id=1").Scan(&encrypted)
	return encrypted, err
}

func (s *Store) EnqueueNotificationEvent(event domain.NotificationEvent, now time.Time) (bool, error) {
	if event.CertificateID == "" || event.FingerprintSHA256 == "" || event.EventKey == "" || event.EventType == "" {
		return false, errors.New("notification event identity fields are required")
	}
	if len(event.Payload) == 0 || len(event.Payload) > 32*1024 || !json.Valid(event.Payload) {
		return false, errors.New("notification event payload must be valid JSON up to 32 KiB")
	}
	result, err := s.db.Exec(`INSERT OR IGNORE INTO notification_events(
 id,certificate_id,fingerprint_sha256,event_key,event_type,payload_json,status,attempts,
 next_attempt_at,last_error,lease_until,created_at,sent_at)
VALUES(lower(hex(randomblob(16))),?,?,?,?,?,'pending',0,?,'','',?,NULL)`,
		event.CertificateID, event.FingerprintSHA256, event.EventKey, event.EventType,
		string(event.Payload), now.UTC().Format(time.RFC3339Nano), now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	return affected == 1, err
}

func (s *Store) ClaimNotificationEvents(now time.Time, lease time.Duration, limit int) ([]domain.NotificationEvent, error) {
	if lease <= 0 {
		lease = time.Minute
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	now = now.UTC()
	nowText := now.Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT id,certificate_id,fingerprint_sha256,event_key,event_type,payload_json,
status,attempts,next_attempt_at,last_error,created_at,sent_at
FROM notification_events
WHERE attempts<10 AND ((status='pending' AND julianday(next_attempt_at)<=julianday(?)) OR (status='sending' AND julianday(lease_until)<=julianday(?)))
ORDER BY created_at ASC LIMIT ?`, nowText, nowText, limit)
	if err != nil {
		return nil, err
	}
	items := make([]domain.NotificationEvent, 0)
	for rows.Next() {
		var item domain.NotificationEvent
		var payload, next, created string
		var sent sql.NullString
		if err = rows.Scan(&item.ID, &item.CertificateID, &item.FingerprintSHA256, &item.EventKey,
			&item.EventType, &payload, &item.Status, &item.Attempts, &next, &item.LastError, &created, &sent); err != nil {
			rows.Close()
			return nil, err
		}
		item.Payload = json.RawMessage(payload)
		item.NextAttemptAt, err = time.Parse(time.RFC3339Nano, next)
		if err != nil {
			rows.Close()
			return nil, err
		}
		item.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if sent.Valid {
			value, parseErr := time.Parse(time.RFC3339Nano, sent.String)
			if parseErr != nil {
				rows.Close()
				return nil, parseErr
			}
			item.SentAt = &value
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	leaseUntil := now.Add(lease).Format(time.RFC3339Nano)
	claimed := make([]domain.NotificationEvent, 0, len(items))
	for _, item := range items {
		result, updateErr := tx.Exec(`UPDATE notification_events
SET status='sending',attempts=attempts+1,lease_until=?
WHERE id=? AND attempts=? AND attempts<10
AND ((status='pending' AND julianday(next_attempt_at)<=julianday(?)) OR (status='sending' AND julianday(lease_until)<=julianday(?)))`,
			leaseUntil, item.ID, item.Attempts, nowText, nowText)
		if updateErr != nil {
			return nil, updateErr
		}
		affected, affectedErr := result.RowsAffected()
		if affectedErr != nil {
			return nil, affectedErr
		}
		if affected == 1 {
			item.Status = "sending"
			item.Attempts++
			claimed = append(claimed, item)
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (s *Store) FinishNotificationEvent(id string, success bool, now time.Time, retryAfter time.Duration, message string, attempts int) error {
	now = now.UTC()
	if success {
		_, err := s.db.Exec(`UPDATE notification_events
SET status='sent',lease_until='',last_error='',sent_at=? WHERE id=? AND status='sending'`, now.Format(time.RFC3339Nano), id)
		return err
	}
	status := "pending"
	if attempts >= 10 {
		status = "failed"
	}
	if retryAfter <= 0 {
		retryAfter = time.Hour
	}
	next := now.Add(retryAfter).Format(time.RFC3339Nano)
	_, err := s.db.Exec(`UPDATE notification_events
SET status=?,lease_until='',next_attempt_at=?,last_error=? WHERE id=? AND status='sending'`,
		status, next, message, id)
	return err
}

func (s *Store) ListNotificationEvents(limit int) ([]domain.NotificationEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id,certificate_id,fingerprint_sha256,event_key,event_type,payload_json,
status,attempts,next_attempt_at,last_error,created_at,sent_at
FROM notification_events ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.NotificationEvent, 0)
	for rows.Next() {
		var item domain.NotificationEvent
		var payload, next, created string
		var sent sql.NullString
		if err = rows.Scan(&item.ID, &item.CertificateID, &item.FingerprintSHA256, &item.EventKey,
			&item.EventType, &payload, &item.Status, &item.Attempts, &next, &item.LastError, &created, &sent); err != nil {
			return nil, err
		}
		item.Payload = json.RawMessage(payload)
		item.NextAttemptAt, err = time.Parse(time.RFC3339Nano, next)
		if err != nil {
			return nil, err
		}
		item.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return nil, err
		}
		if sent.Valid {
			value, parseErr := time.Parse(time.RFC3339Nano, sent.String)
			if parseErr != nil {
				return nil, parseErr
			}
			item.SentAt = &value
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func parseOptionalTime(value string) *time.Time {
	if value == "" {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil
	}
	return &parsed
}
