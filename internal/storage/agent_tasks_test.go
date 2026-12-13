package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func newTaskTestStore(t *testing.T) (*Store, time.Time) {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "tasks.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err = store.CreateAgent(domain.Agent{
		ID: "agent-1", Name: "test-agent", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		store.Close()
		t.Fatal(err)
	}
	return store, now
}

func TestAgentTaskLeaseAndCompletionRequireCurrentLease(t *testing.T) {
	store, now := newTaskTestStore(t)
	defer store.Close()

	task := domain.AgentTask{
		ID: "task-1", AgentID: "agent-1", Kind: "agent.ping",
		Payload: json.RawMessage("{}"), Signature: "signed-task-1", MaxAttempts: 3, CreatedAt: now, UpdatedAt: now,
	}
	if err := store.CreateAgentTask(task); err != nil {
		t.Fatal(err)
	}

	claimed, err := store.ClaimAgentTasks("agent-1", now, time.Minute, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 1 || claimed[0].Status != "leased" || claimed[0].Attempts != 1 || claimed[0].LeaseToken == "" || claimed[0].Signature != "signed-task-1" {
		t.Fatalf("unexpected claimed tasks: %#v", claimed)
	}
	leasedTask, err := store.GetAgentTaskForLease("agent-1", "task-1", claimed[0].LeaseToken, now.Add(10*time.Second))
	if err != nil || leasedTask.Signature != "signed-task-1" {
		t.Fatalf("GetAgentTaskForLease = %#v, err=%v", leasedTask, err)
	}

	ok, err := store.CompleteAgentTask("agent-1", "task-1", "wrong-token", "succeeded", json.RawMessage("{\"ok\":true}"), "", now.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("completion with the wrong lease token must be rejected")
	}

	ok, err = store.CompleteAgentTask("agent-1", "task-1", claimed[0].LeaseToken, "succeeded", json.RawMessage("{\"ok\":true}"), "", now.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("completion with the current lease token should succeed")
	}

	items, err := store.ListAgentTasks(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Status != "succeeded" || string(items[0].Result) != "{\"ok\":true}" || items[0].CompletedAt == nil {
		t.Fatalf("unexpected completed task: %#v", items[0])
	}
}

func TestSignUnsignedAgentTasksBackfillsOnlyMissingSignatures(t *testing.T) {
	store, now := newTaskTestStore(t)
	defer store.Close()
	for _, task := range []domain.AgentTask{
		{ID: "legacy-task-1", AgentID: "agent-1", Kind: "agent.ping", Payload: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now},
		{ID: "already-signed", AgentID: "agent-1", Kind: "agent.ping", Payload: json.RawMessage(`{}`), Signature: "existing-signature", CreatedAt: now, UpdatedAt: now},
	} {
		if err := store.CreateAgentTask(task); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SignUnsignedAgentTasks(func(task domain.AgentTask) (string, error) {
		return "signature:" + task.ID, nil
	}); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListAgentTasks(10)
	if err != nil {
		t.Fatal(err)
	}
	signatures := map[string]string{}
	for _, task := range items {
		signatures[task.ID] = task.Signature
	}
	if signatures["legacy-task-1"] != "signature:legacy-task-1" {
		t.Fatalf("legacy task was not signed: %#v", signatures)
	}
	if signatures["already-signed"] != "existing-signature" {
		t.Fatalf("existing task signature was overwritten: %#v", signatures)
	}
	hasSigned, err := store.HasSignedAgentTasks()
	if err != nil || !hasSigned {
		t.Fatalf("HasSignedAgentTasks = %v, err=%v", hasSigned, err)
	}
}

func TestHasActiveAgentUpgradeTracksQueuedAndLeasedTasks(t *testing.T) {
	store, now := newTaskTestStore(t)
	defer store.Close()
	if active, err := store.HasActiveAgentUpgrade("agent-1"); err != nil || active {
		t.Fatalf("initial HasActiveAgentUpgrade = %v, err=%v", active, err)
	}
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "upgrade-task", AgentID: "agent-1", Kind: "agent.upgrade",
		Payload: json.RawMessage(`{"version":"0.7.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`),
		Signature: "test-signature", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if active, err := store.HasActiveAgentUpgrade("agent-1"); err != nil || !active {
		t.Fatalf("queued HasActiveAgentUpgrade = %v, err=%v", active, err)
	}
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "upgrade-task-duplicate", AgentID: "agent-1", Kind: "agent.upgrade",
		Payload: json.RawMessage(`{"version":"0.8.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`),
		Signature: "test-signature", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}); !errors.Is(err, ErrAgentUpgradeAlreadyQueued) {
		t.Fatalf("duplicate active upgrade error=%v, want ErrAgentUpgradeAlreadyQueued", err)
	}
	claimed, err := store.ClaimAgentTasks("agent-1", now, time.Minute, 5)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim upgrade task: tasks=%#v err=%v", claimed, err)
	}
	if active, err := store.HasActiveAgentUpgrade("agent-1"); err != nil || !active {
		t.Fatalf("leased HasActiveAgentUpgrade = %v, err=%v", active, err)
	}
	ok, err := store.CompleteAgentTask("agent-1", "upgrade-task", claimed[0].LeaseToken, "succeeded", json.RawMessage(`{}`), "", now.Add(time.Second))
	if err != nil || !ok {
		t.Fatalf("complete upgrade task: ok=%v err=%v", ok, err)
	}
	if active, err := store.HasActiveAgentUpgrade("agent-1"); err != nil || active {
		t.Fatalf("completed HasActiveAgentUpgrade = %v, err=%v", active, err)
	}
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "upgrade-task-next", AgentID: "agent-1", Kind: "agent.upgrade",
		Payload: json.RawMessage(`{"version":"0.8.0","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`),
		Signature: "test-signature", MaxAttempts: 2, CreatedAt: now.Add(2*time.Second), UpdatedAt: now.Add(2*time.Second),
	}); err != nil {
		t.Fatalf("new upgrade after completion: %v", err)
	}
}

func TestAgentTaskLeaseExpiryRetriesAndStopsAtMaxAttempts(t *testing.T) {
	store, now := newTaskTestStore(t)
	defer store.Close()

	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "task-retry", AgentID: "agent-1", Kind: "agent.ping",
		Payload: json.RawMessage("{}"), MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	first, err := store.ClaimAgentTasks("agent-1", now, time.Minute, 5)
	if err != nil || len(first) != 1 || first[0].Attempts != 1 {
		t.Fatalf("first claim = %#v, err=%v", first, err)
	}
	second, err := store.ClaimAgentTasks("agent-1", now.Add(2*time.Minute), time.Minute, 5)
	if err != nil || len(second) != 1 || second[0].Attempts != 2 {
		t.Fatalf("second claim = %#v, err=%v", second, err)
	}
	if first[0].LeaseToken == second[0].LeaseToken {
		t.Fatal("each claim must receive a fresh lease token")
	}

	third, err := store.ClaimAgentTasks("agent-1", now.Add(4*time.Minute), time.Minute, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(third) != 0 {
		t.Fatalf("task should stop being claimed after max attempts: %#v", third)
	}
	items, err := store.ListAgentTasks(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Status != "failed" || items[0].Attempts != 2 {
		t.Fatalf("task should be failed after exhausting leases: %#v", items)
	}
}

func TestDeploymentTaskRetryIsAtomicAndPreservesHistory(t *testing.T) {
	store, now := newTaskTestStore(t)
	defer store.Close()
	payload := json.RawMessage(`{"certificateId":"cert-1","serverName":"example.com","verifyAddress":"127.0.0.1","verifyPort":443}`)
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "deploy-original", AgentID: "agent-1", Kind: "nginx.deploy",
		Payload: payload, MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimAgentTasks("agent-1", now, time.Minute, 5)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim original deployment: tasks=%#v err=%v", claimed, err)
	}
	ok, err := store.CompleteAgentTask("agent-1", "deploy-original", claimed[0].LeaseToken,
		"failed", json.RawMessage(`{"tlsVerified":false}`), "TLS fingerprint mismatch", now.Add(10*time.Second))
	if err != nil || !ok {
		t.Fatalf("fail original deployment: ok=%v err=%v", ok, err)
	}

	retry, err := store.CreateSignedAgentTaskRetry("deploy-original", "deploy-retry", "signed-deploy-retry", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if retry.Status != "queued" || retry.Attempts != 0 || retry.Signature != "signed-deploy-retry" || retry.RetryOf != "deploy-original" ||
		retry.AgentID != "agent-1" || retry.Kind != "nginx.deploy" || string(retry.Payload) != string(payload) {
		t.Fatalf("unexpected retry task: %#v", retry)
	}
	if _, err = store.CreateAgentTaskRetry("deploy-original", "deploy-retry-duplicate", now.Add(2*time.Minute)); !errors.Is(err, ErrAgentTaskAlreadyRetried) {
		t.Fatalf("duplicate retry should be rejected, got %v", err)
	}

	items, err := store.ListDeploymentTasks(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("expected original and retry in deployment history, got %#v", items)
	}
	var originalFound, retryFound bool
	for _, item := range items {
		if item.ID == "deploy-original" {
			originalFound = item.Status == "failed" && item.RetryOf == "" && item.RetriedBy == "deploy-retry"
		}
		if item.ID == "deploy-retry" {
			retryFound = item.Status == "queued" && item.RetryOf == "deploy-original"
		}
	}
	if !originalFound || !retryFound {
		t.Fatalf("deployment history lost original/retry relationship: %#v", items)
	}
}

func TestOnlyFailedDeploymentTasksCanBeRetried(t *testing.T) {
	store, now := newTaskTestStore(t)
	defer store.Close()
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "ping-task", AgentID: "agent-1", Kind: "agent.ping",
		Payload: json.RawMessage(`{}`), MaxAttempts: 1, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateAgentTaskRetry("ping-task", "ping-retry", now.Add(time.Minute)); !errors.Is(err, ErrAgentTaskNotRetryable) {
		t.Fatalf("non-deployment task should not be retryable, got %v", err)
	}
	if _, err := store.CreateAgentTaskRetry("missing-task", "missing-retry", now.Add(time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing task should return sql.ErrNoRows, got %v", err)
	}
}
