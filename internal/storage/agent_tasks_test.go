package storage

import (
	"encoding/json"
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
		Payload: json.RawMessage("{}"), MaxAttempts: 3, CreatedAt: now, UpdatedAt: now,
	}
	if err := store.CreateAgentTask(task); err != nil {
		t.Fatal(err)
	}

	claimed, err := store.ClaimAgentTasks("agent-1", now, time.Minute, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 1 || claimed[0].Status != "leased" || claimed[0].Attempts != 1 || claimed[0].LeaseToken == "" {
		t.Fatalf("unexpected claimed tasks: %#v", claimed)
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
