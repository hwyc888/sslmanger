package storage

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

const agentTaskColumns = "id,agent_id,kind,payload_json,signature,status,attempts,max_attempts,lease_token,lease_expires_at_ns,result_json,error,created_at,updated_at,completed_at,(SELECT original_task_id FROM agent_task_retries WHERE retry_task_id=agent_tasks.id),(SELECT retry_task_id FROM agent_task_retries WHERE original_task_id=agent_tasks.id)"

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
		"INSERT INTO agent_tasks(id,agent_id,kind,payload_json,signature,status,attempts,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,0,?,?,?)",
		task.ID, task.AgentID, task.Kind, string(task.Payload), task.Signature, task.Status, task.MaxAttempts,
		task.CreatedAt.UTC().Format(time.RFC3339Nano), task.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	if task.Kind == "agent.upgrade" && err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed: agent_tasks.agent_id") {
		return ErrAgentUpgradeAlreadyQueued
	}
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


var (
	ErrAgentTaskNotRetryable = errors.New("only failed deployment tasks can be retried")
	ErrAgentTaskAlreadyRetried = errors.New("deployment task has already been retried")
	ErrAgentUpgradeAlreadyQueued = errors.New("Agent already has an active upgrade task")
)

func (s *Store) GetAgentTaskByID(taskID string) (domain.AgentTask, error) {
	if taskID == "" {
		return domain.AgentTask{}, errors.New("task ID is required")
	}
	return scanAgentTask(s.db.QueryRow("SELECT "+agentTaskColumns+" FROM agent_tasks WHERE id=?", taskID))
}

func (s *Store) ListDeploymentTasks(limit int) ([]domain.AgentTask, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.Query("SELECT "+agentTaskColumns+" FROM agent_tasks WHERE kind IN ('nginx.deploy','iis.deploy') ORDER BY created_at DESC LIMIT ?", limit)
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

// CreateAgentTaskRetry atomically creates one fresh task for a failed deployment.
// The original task remains immutable and the retry relationship is recorded.
func (s *Store) CreateAgentTaskRetry(originalTaskID, retryTaskID string, now time.Time) (domain.AgentTask, error) {
	return s.createAgentTaskRetry(originalTaskID, retryTaskID, "", now)
}

func (s *Store) CreateSignedAgentTaskRetry(originalTaskID, retryTaskID, signature string, now time.Time) (domain.AgentTask, error) {
	if signature == "" {
		return domain.AgentTask{}, errors.New("signed Agent task retry requires a signature")
	}
	return s.createAgentTaskRetry(originalTaskID, retryTaskID, signature, now)
}

func (s *Store) createAgentTaskRetry(originalTaskID, retryTaskID, signature string, now time.Time) (domain.AgentTask, error) {
	if originalTaskID == "" || retryTaskID == "" {
		return domain.AgentTask{}, errors.New("original and retry task IDs are required")
	}
	now = now.UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return domain.AgentTask{}, err
	}
	defer tx.Rollback()

	var original domain.AgentTask
	var payload, status string
	err = tx.QueryRow("SELECT agent_id,kind,payload_json,status,max_attempts FROM agent_tasks WHERE id=?", originalTaskID).
		Scan(&original.AgentID, &original.Kind, &payload, &status, &original.MaxAttempts)
	if err != nil {
		return domain.AgentTask{}, err
	}
	if status != "failed" || (original.Kind != "nginx.deploy" && original.Kind != "iis.deploy") {
		return domain.AgentTask{}, ErrAgentTaskNotRetryable
	}
	var exists int
	err = tx.QueryRow("SELECT 1 FROM agent_task_retries WHERE original_task_id=?", originalTaskID).Scan(&exists)
	if err == nil {
		return domain.AgentTask{}, ErrAgentTaskAlreadyRetried
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return domain.AgentTask{}, err
	}

	original.ID = retryTaskID
	original.Payload = json.RawMessage(payload)
	original.Signature = signature
	original.Status = "queued"
	original.Attempts = 0
	original.LeaseToken = ""
	original.LeaseExpiresAt = nil
	original.Result = nil
	original.Error = ""
	original.CreatedAt = now
	original.UpdatedAt = now
	original.CompletedAt = nil
	original.RetryOf = originalTaskID
	if original.MaxAttempts <= 0 {
		original.MaxAttempts = 2
	}
	_, err = tx.Exec(
		"INSERT INTO agent_tasks(id,agent_id,kind,payload_json,signature,status,attempts,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,0,?,?,?)",
		original.ID, original.AgentID, original.Kind, string(original.Payload), signature, original.Status,
		original.MaxAttempts, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return domain.AgentTask{}, err
	}
	_, err = tx.Exec("INSERT INTO agent_task_retries(original_task_id,retry_task_id,created_at) VALUES(?,?,?)",
		originalTaskID, retryTaskID, now.Format(time.RFC3339Nano))
	if err != nil {
		return domain.AgentTask{}, err
	}
	if err = tx.Commit(); err != nil {
		return domain.AgentTask{}, err
	}
	return original, nil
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
	var payload, signature, result, created, updated string
	var leaseExpires int64
	var completed, retryOf, retriedBy sql.NullString
	if err := row.Scan(
		&task.ID, &task.AgentID, &task.Kind, &payload, &signature, &task.Status, &task.Attempts, &task.MaxAttempts,
		&task.LeaseToken, &leaseExpires, &result, &task.Error, &created, &updated, &completed, &retryOf, &retriedBy,
	); err != nil {
		return task, err
	}
	if retryOf.Valid {
		task.RetryOf = retryOf.String
	}
	if retriedBy.Valid {
		task.RetriedBy = retriedBy.String
	}
	if payload != "" {
		task.Payload = json.RawMessage(payload)
	}
	task.Signature = signature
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


func (s *Store) HasActiveAgentUpgrade(agentID string) (bool, error) {
	if agentID == "" {
		return false, errors.New("agent ID is required")
	}
	var exists int
	err := s.db.QueryRow(
		"SELECT EXISTS(SELECT 1 FROM agent_tasks WHERE agent_id=? AND kind='agent.upgrade' AND status IN ('queued','leased'))",
		agentID,
	).Scan(&exists)
	return exists == 1, err
}

func (s *Store) GetAgentTaskForLease(agentID, taskID, leaseToken string, now time.Time) (domain.AgentTask, error) {
	if agentID == "" || taskID == "" || leaseToken == "" {
		return domain.AgentTask{}, errors.New("agent ID, task ID and lease token are required")
	}
	return scanAgentTask(s.db.QueryRow(
		"SELECT "+agentTaskColumns+" FROM agent_tasks WHERE id=? AND agent_id=? AND status='leased' AND lease_token=? AND lease_expires_at_ns>?",
		taskID, agentID, leaseToken, now.UTC().UnixNano(),
	))
}

func (s *Store) SignUnsignedAgentTasks(sign func(domain.AgentTask) (string, error)) error {
	if sign == nil {
		return errors.New("Agent task signer is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	rows, err := tx.Query("SELECT id,agent_id,kind,payload_json,created_at FROM agent_tasks WHERE signature=''")
	if err != nil {
		return err
	}
	tasks := make([]domain.AgentTask, 0)
	for rows.Next() {
		var task domain.AgentTask
		var payload, createdAt string
		if err := rows.Scan(&task.ID, &task.AgentID, &task.Kind, &payload, &createdAt); err != nil {
			rows.Close()
			return err
		}
		task.Payload = json.RawMessage(payload)
		task.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
		if err != nil {
			rows.Close()
			return fmt.Errorf("parse unsigned Agent task creation time: %w", err)
		}
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, task := range tasks {
		signature, err := sign(task)
		if err != nil {
			return fmt.Errorf("sign legacy Agent task %s: %w", task.ID, err)
		}
		if signature == "" {
			return fmt.Errorf("signer returned an empty signature for Agent task %s", task.ID)
		}
		result, err := tx.Exec("UPDATE agent_tasks SET signature=? WHERE id=? AND signature=''", signature, task.ID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("legacy Agent task %s changed while signing", task.ID)
		}
	}
	return tx.Commit()
}

func (s *Store) HasSignedAgentTasks() (bool, error) {
	var exists int
	err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM agent_tasks WHERE signature<>'')").Scan(&exists)
	return exists == 1, err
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
