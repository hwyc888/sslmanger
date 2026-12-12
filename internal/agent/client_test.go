package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPollExecutesAndAcknowledgesPingTask(t *testing.T) {
	var completion map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/tasks/poll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tasks": []any{map[string]any{
					"id": "task-1", "kind": "agent.ping", "payload": map[string]any{}, "attempts": 1, "leaseToken": "lease-1",
				}},
			})
		case "/api/v1/agent/tasks/task-1/complete":
			if err := json.NewDecoder(r.Body).Decode(&completion); err != nil {
				t.Errorf("decode completion: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	err := poll(context.Background(), server.Client(), Config{ServerURL: server.URL, AgentID: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	if completion["leaseToken"] != "lease-1" || completion["status"] != "succeeded" {
		t.Fatalf("unexpected task completion: %#v", completion)
	}
	result, ok := completion["result"].(map[string]any)
	if !ok || result["agentId"] != "agent-1" || result["version"] != Version {
		t.Fatalf("unexpected ping result: %#v", completion["result"])
	}
}

func TestPollFailsClosedForUnsupportedTaskKinds(t *testing.T) {
	var completion map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/tasks/poll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tasks": []any{map[string]any{
					"id": "task-2", "kind": "system.exec", "payload": map[string]any{}, "attempts": 1, "leaseToken": "lease-2",
				}},
			})
		case "/api/v1/agent/tasks/task-2/complete":
			if err := json.NewDecoder(r.Body).Decode(&completion); err != nil {
				t.Errorf("decode completion: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	err := poll(context.Background(), server.Client(), Config{ServerURL: server.URL, AgentID: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	if completion["status"] != "failed" || completion["error"] == nil {
		t.Fatalf("unsupported task should be rejected: %#v", completion)
	}
}
