package storage

import (
	"errors"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func (s *Store) CreateApprovalRequest(item domain.ApprovalRequest) error {
	if item.ID == "" || item.Action == "" || item.Resource == "" || item.RequesterID == "" || len(item.PayloadEncrypted) == 0 {
		return errors.New("approval ID, action, resource, requester and encrypted payload are required")
	}
	if item.Status != "pending" {
		return errors.New("new approval requests must be pending")
	}
	if !item.ExpiresAt.After(item.CreatedAt) {
		return errors.New("approval expiry must be later than creation time")
	}
	_, err := s.db.Exec(`INSERT INTO approval_requests(
	id,action,target_id,resource,summary,requester_id,requester_name,status,created_at,expires_at,payload_encrypted)
	VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, item.Action, item.TargetID, item.Resource, item.Summary, item.RequesterID, item.RequesterName,
		item.Status, item.CreatedAt.UTC().Format(time.RFC3339Nano), item.ExpiresAt.UTC().Format(time.RFC3339Nano), item.PayloadEncrypted)
	return err
}

func (s *Store) scanApprovalRequest(row rowScanner, includePayload bool) (domain.ApprovalRequest, error) {
	var item domain.ApprovalRequest
	var created, expires, reviewed string
	var resultID, message string
	values := []any{&item.ID, &item.Action, &item.TargetID, &item.Resource, &item.Summary, &item.RequesterID,
		&item.RequesterName, &item.Status, &created, &expires, &item.ReviewedBy, &reviewed,
		&item.ReviewComment, &resultID, &message}
	if includePayload {
		values = append(values, &item.PayloadEncrypted)
	}
	if err := row.Scan(values...); err != nil {
		return item, err
	}
	item.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	item.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if reviewed != "" {
		value, err := time.Parse(time.RFC3339Nano, reviewed)
		if err != nil {
			return item, err
		}
		item.ReviewedAt = &value
	}
	item.ResultID = resultID
	item.Error = message
	return item, nil
}

func (s *Store) GetApprovalRequest(id string) (domain.ApprovalRequest, error) {
	row := s.db.QueryRow(`SELECT id,action,target_id,resource,summary,requester_id,requester_name,status,created_at,expires_at,reviewed_by,reviewed_at,review_comment,result_id,error,payload_encrypted
	FROM approval_requests WHERE id=?`, id)
	return s.scanApprovalRequest(row, true)
}

func (s *Store) ListApprovalRequests(limit int, requesterID string) ([]domain.ApprovalRequest, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	query := `SELECT id,action,target_id,resource,summary,requester_id,requester_name,status,created_at,expires_at,reviewed_by,reviewed_at,review_comment,result_id,error
	FROM approval_requests`
	args := []any{}
	if requesterID != "" {
		query += " WHERE requester_id=?"
		args = append(args, requesterID)
	}
	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.ApprovalRequest, 0)
	for rows.Next() {
		item, scanErr := s.scanApprovalRequest(rows, false)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ExpireApprovalRequests(now time.Time) error {
	nowText := now.UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec("UPDATE approval_requests SET status='expired',payload_encrypted=X'' WHERE status='pending' AND expires_at<=?", nowText); err != nil {
		return err
	}
	staleBefore := now.UTC().Add(-2 * time.Hour).Format(time.RFC3339Nano)
	_, err := s.db.Exec("UPDATE approval_requests SET status='failed',error='approval execution was interrupted; inspect resources before submitting a new request',payload_encrypted=X'' WHERE status='processing' AND reviewed_at<=?", staleBefore)
	return err
}

func (s *Store) ClaimApprovalRequest(id, reviewer string, now time.Time) (bool, error) {
	nowText := now.UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec("UPDATE approval_requests SET status='expired',payload_encrypted=X'' WHERE id=? AND status='pending' AND expires_at<=?", id, nowText); err != nil {
		return false, err
	}
	result, err := s.db.Exec(`UPDATE approval_requests SET status='processing',reviewed_by=?,reviewed_at=?
	WHERE id=? AND status='pending' AND expires_at>?`, reviewer, nowText, id, nowText)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (s *Store) RejectApprovalRequest(id, reviewer, comment string, now time.Time) (bool, error) {
	nowText := now.UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec("UPDATE approval_requests SET status='expired',payload_encrypted=X'' WHERE id=? AND status='pending' AND expires_at<=?", id, nowText); err != nil {
		return false, err
	}
	result, err := s.db.Exec(`UPDATE approval_requests SET status='rejected',reviewed_by=?,reviewed_at=?,review_comment=?,payload_encrypted=X''
	WHERE id=? AND status='pending' AND expires_at>?`, reviewer, nowText, comment, id, nowText)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (s *Store) FinishApprovalRequest(id, status, resultID, message string, now time.Time) (bool, error) {
	if status != "approved" && status != "failed" {
		return false, errors.New("approval completion status must be approved or failed")
	}
	result, err := s.db.Exec(`UPDATE approval_requests SET status=?,result_id=?,error=?,payload_encrypted=X''
	WHERE id=? AND status='processing'`, status, resultID, message, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}
