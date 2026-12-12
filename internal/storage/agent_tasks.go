package storage

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

const agentTaskColumns = "id,agent_id,kind,payload_json,status,attempts,max_attempts,lease_token,lease_expires_at_ns,result_json,error,created_at,updated_at,completed_at"

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *Store) CreateAgentTask(task domain.AgentTask) error {
	if task.ID == "" || task.AgentID == "" || task.Kind == "" {
		return errors.New("task ID, agent ID and kind are required")
	}
	if len(task.Payload) == 0 {
		task.Payload = json.RawMessage("{}")
	}
	if !json.Valid(task.Payload) {
		return errors.New("task payload must be valid JSON")
	}
	if task.Status == "" {
		task.Status = "queued"
	}
	if task.Status != "queued" {
		return errors.New("new agent tasks must start in queued status")
	}
	if task.MaxAttempts <= 0 {
		task.MaxAttempts = 3
	}
	if task.MaxAttempts > 10 {
		return errors.New("max attempts cannot exceed 10")
	}
	now := time.Now().UTC()
	if task.CreatedAt.IsZero() {
		task.CreatedAt = now
	}
	if task.UpdatedAt.IsZero() {
		task.UpdatedAt = task.CreatedAt
	}
	_, err := s.db.Exec(
		"INSERT INTO agent_tasks(id,agent_id,kind,payload_json,status,attempts,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,0,?,?,?)",
		task.ID, task.AgentID, task.Kind, string(task.Payload), task.Status, task.MaxAttempts,
		task.CreatedAt.UTC().Format(time.RFC3339Nano), task.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) ListAgentTasks(limit int) ([]domain.AgentTask, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.Query("SELECT "+agentTaskColumns+" FROM agent_tasks ORDER BY created_at DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.AgentTask, 0)
	for rows.Next() {
		item, scanErr := scanAgentTask(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ClaimAgentTasks(agentID string, now time.Time, leaseDuration time.Duration, limit int) ([]domain.AgentTask, error) {
	if agentID == "" {
		return nil, errors.New("agent ID is required")
	}
	if leaseDuration <= 0 {
		leaseDuration = time.Minute
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 10 {
		limit = 10
	}
	now = now.UTC()
	nowText := now.Format(time.RFC3339Nano)
	nowNanos := now.UnixNano()

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	_, err = tx.Exec(
		"UPDATE agent_tasks SET status='failed',error=CASE WHEN error='' THEN 'lease expired; maximum attempts reached' ELSE error END,lease_token='',lease_expires_at_ns=0,completed_at=?,updated_at=? WHERE agent_id=? AND status='leased' AND lease_expires_at_ns<=? AND attempts>=max_attempts",
		nowText, nowText, agentID, nowNanos,
	)
	if err != nil {
		return nil, err
	}

	rows, err := tx.Query(
		"SELECT "+agentTaskColumns+" FROM agent_tasks WHERE agent_id=? AND attempts<max_attempts AND (status='queued' OR (status='leased' AND lease_expires_at_ns<=?)) ORDER BY created_at ASC LIMIT ?",
		agentID, nowNanos, limit,
	)
	if err != nil {
		return nil, err
	}
	candidates := make([]domain.AgentTask, 0)
	for rows.Next() {
		task, scanErr := scanAgentTask(rows)
		if scanErr != nil {
			rows.Close()
			return nil, scanErr
		}
		candidates = append(candidates, task)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}

	claimed := make([]domain.AgentTask, 0, len(candidates))
	leaseExpires := now.Add(leaseDuration).UTC()
	for _, task := range candidates {
		token, tokenErr := newAgentTaskLeaseToken()
		if tokenErr != nil {
			return nil, tokenErr
		}
		result, updateErr := tx.Exec(
			"UPDATE agent_tasks SET status='leased',attempts=attempts+1,lease_token=?,lease_expires_at_ns=?,updated_at=? WHERE id=? AND agent_id=? AND attempts=? AND attempts<max_attempts AND (status='queued' OR (status='leased' AND lease_expires_at_ns<=?))",
			token, leaseExpires.UnixNano(), nowText, task.ID, agentID, task.Attempts, nowNanos,
		)
		if updateErr != nil {
			return nil, updateErr
		}
		affected, affectedErr := result.RowsAffected()
		if affectedErr != nil {
			return nil, affectedErr
		}
		if affected != 1 {
			continue
		}
		task.Status = "leased"
		task.Attempts++
		task.LeaseToken = token
		task.LeaseExpiresAt = &leaseExpires
		task.UpdatedAt = now
		claimed = append(claimed, task)
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (s *Store) GetAgentTask(agentID, taskID string) (domain.AgentTask, error) {
	if agentID == "" || taskID == "" {
		return domain.AgentTask{}, errors.New("agent ID and task ID are required")
	}
	row := s.db.QueryRow("SELECT "+agentTaskColumns+" FROM agent_tasks WHERE id=? AND agent_id=?", taskID, agentID)
	return scanAgentTask(row)
}

func (s *Store) CompleteAgentTask(agentID, taskID, leaseToken, status string, resultJSON json.RawMessage, errorMessage string, now time.Time) (bool, error) {
	if agentID == "" || taskID == "" || leaseToken == "" {
		return false, errors.New("agent ID, task ID and lease token are required")
	}
	if status != "succeeded" && status != "failed" {
		return false, errors.New("task status must be succeeded or failed")
	}
	if len(resultJSON) > 64*1024 {
		return false, errors.New("task result exceeds 64 KiB")
	}
	if len(resultJSON) > 0 && !json.Valid(resultJSON) {
		return false, errors.New("task result must be valid JSON")
	}
	if len(errorMessage) > 2048 {
		return false, errors.New("task error exceeds 2048 characters")
	}
	now = now.UTC()
	resultText := string(resultJSON)
	result, err := s.db.Exec(
		"UPDATE agent_tasks SET status=?,result_json=?,error=?,lease_token='',lease_expires_at_ns=0,completed_at=?,updated_at=? WHERE id=? AND agent_id=? AND status='leased' AND lease_token=? AND lease_expires_at_ns>?",
		status, resultText, errorMessage, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
		taskID, agentID, leaseToken, now.UnixNano(),
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func scanAgentTask(row rowScanner) (domain.AgentTask, error) {
	var task domain.AgentTask
	var payload, result, created, updated string
	var leaseExpires int64
	var completed sql.NullString
	if err := row.Scan(
		&task.ID, &task.AgentID, &task.Kind, &payload, &task.Status, &task.Attempts, &task.MaxAttempts,
		&task.LeaseToken, &leaseExpires, &result, &task.Error, &created, &updated, &completed,
	); err != nil {
		return task, err
	}
	if payload != "" {
		task.Payload = json.RawMessage(payload)
	}
	if result != "" {
		task.Result = json.RawMessage(result)
	}
	if leaseExpires > 0 {
		value := time.Unix(0, leaseExpires).UTC()
		task.LeaseExpiresAt = &value
	}
	var err error
	if task.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
		return task, fmt.Errorf("parse task created time: %w", err)
	}
	if task.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated); err != nil {
		return task, fmt.Errorf("parse task updated time: %w", err)
	}
	if completed.Valid {
		value, parseErr := time.Parse(time.RFC3339Nano, completed.String)
		if parseErr != nil {
			return task, fmt.Errorf("parse task completed time: %w", parseErr)
		}
		task.CompletedAt = &value
	}
	return task, nil
}

func newAgentTaskLeaseToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate task lease token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}


func (s *Store) GetAgentTaskPayloadForLease(agentID, taskID, leaseToken string, now time.Time) (string, json.RawMessage, error) {
	var kind, payload string
	err := s.db.QueryRow(
		"SELECT kind,payload_json FROM agent_tasks WHERE id=? AND agent_id=? AND status='leased' AND lease_token=? AND lease_expires_at_ns>?",
		taskID, agentID, leaseToken, now.UTC().UnixNano(),
	).Scan(&kind, &payload)
	if err != nil {
		return "", nil, err
	}
	return kind, json.RawMessage(payload), nil
}
