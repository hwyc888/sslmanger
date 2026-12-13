package storage

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func TestApprovalRequestLifecycleAndRequesterFiltering(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "approvals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	for _, item := range []domain.ApprovalRequest{
		{ID: "approval-a", Action: "certificate.renew", Resource: "cert-a", Summary: "Renew cert-a", RequesterID: "operator-a", RequesterName: "Ops A", Status: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Hour), PayloadEncrypted: []byte("ciphertext-a")},
		{ID: "approval-b", Action: "deployment.nginx", TargetID: "agent-b", Resource: "agent-b/cert-b", Summary: "Deploy cert-b", RequesterID: "operator-b", RequesterName: "Ops B", Status: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Hour), PayloadEncrypted: []byte("ciphertext-b")},
	} {
		if err := store.CreateApprovalRequest(item); err != nil {
			t.Fatal(err)
		}
	}

	all, err := store.ListApprovalRequests(100, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("list all approvals: count=%d err=%v", len(all), err)
	}
	own, err := store.ListApprovalRequests(100, "operator-a")
	if err != nil || len(own) != 1 || own[0].ID != "approval-a" {
		t.Fatalf("requester filter: items=%#v err=%v", own, err)
	}
	encoded, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "ciphertext") {
		t.Fatal("approval list exposed encrypted action payload")
	}

	claimed, err := store.ClaimApprovalRequest("approval-a", "bootstrap-admin", now.Add(time.Minute))
	if err != nil || !claimed {
		t.Fatalf("claim approval: claimed=%v err=%v", claimed, err)
	}
	claimed, err = store.ClaimApprovalRequest("approval-a", "bootstrap-admin", now.Add(time.Minute))
	if err != nil || claimed {
		t.Fatalf("approval must be claimed once: claimed=%v err=%v", claimed, err)
	}
	finished, err := store.FinishApprovalRequest("approval-a", "approved", "job-a", "", now.Add(2*time.Minute))
	if err != nil || !finished {
		t.Fatalf("finish approval: finished=%v err=%v", finished, err)
	}
	got, err := store.GetApprovalRequest("approval-a")
	if err != nil || got.Status != "approved" || got.ResultID != "job-a" || len(got.PayloadEncrypted) != 0 {
		t.Fatalf("completed approval retained payload or has unexpected state: %#v err=%v", got, err)
	}

	rejected, err := store.RejectApprovalRequest("approval-b", "bootstrap-admin", "Not approved", now.Add(2*time.Minute))
	if err != nil || !rejected {
		t.Fatalf("reject approval: rejected=%v err=%v", rejected, err)
	}
	got, err = store.GetApprovalRequest("approval-b")
	if err != nil || got.Status != "rejected" || got.ReviewComment != "Not approved" || len(got.PayloadEncrypted) != 0 {
		t.Fatalf("unexpected rejected approval: %#v err=%v", got, err)
	}
}

func TestApprovalRequestsExpireAndCannotBeClaimed(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "approval-expiry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateApprovalRequest(domain.ApprovalRequest{
		ID: "expired-approval", Action: "certificate.renew", Resource: "cert-a", Summary: "Renew",
		RequesterID: "operator-a", Status: "pending", CreatedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(-time.Hour), PayloadEncrypted: []byte("ciphertext"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.ExpireApprovalRequests(now); err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimApprovalRequest("expired-approval", "bootstrap-admin", now)
	if err != nil || claimed {
		t.Fatalf("expired approval must not be claimable: claimed=%v err=%v", claimed, err)
	}
	got, err := store.GetApprovalRequest("expired-approval")
	if err != nil || got.Status != "expired" || len(got.PayloadEncrypted) != 0 {
		t.Fatalf("expired approval status=%q payload=%d err=%v", got.Status, len(got.PayloadEncrypted), err)
	}
}


func TestStaleProcessingApprovalIsFailedAndSensitivePayloadCleared(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "approval-processing.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateApprovalRequest(domain.ApprovalRequest{
		ID: "stale-approval", Action: "certificate.renew", Resource: "cert-a", Summary: "Renew",
		RequesterID: "operator-a", Status: "pending", CreatedAt: now.Add(-4 * time.Hour),
		ExpiresAt: now.Add(time.Hour), PayloadEncrypted: []byte("ciphertext"),
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimApprovalRequest("stale-approval", "bootstrap-admin", now.Add(-3*time.Hour))
	if err != nil || !claimed {
		t.Fatalf("claim approval: claimed=%v err=%v", claimed, err)
	}
	if err := store.ExpireApprovalRequests(now); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetApprovalRequest("stale-approval")
	if err != nil || got.Status != "failed" || len(got.PayloadEncrypted) != 0 || !strings.Contains(got.Error, "inspect resources") {
		t.Fatalf("stale processing approval was not safely closed: %#v err=%v", got, err)
	}
}
