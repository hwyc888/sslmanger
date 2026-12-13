package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
)

const approvalLifetime = 24 * time.Hour

func (s *Server) submitApproval(w http.ResponseWriter, r *http.Request, action, targetID, resource, summary string, payload any) bool {
	identity, ok := requestAccessIdentity(r)
	if !ok || identity.Role != "operator" {
		return false
	}
	if s.approvalVault == nil {
		writeError(w, http.StatusServiceUnavailable, "approval_encryption_unavailable", "approval Vault encryption is not initialized")
		return true
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_payload_invalid", "approval payload could not be encoded")
		return true
	}
	defer zeroApprovalPayload(raw)
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_id_error", err.Error())
		return true
	}
	sealed, err := s.approvalVault.Encrypt("approval:"+id, raw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_payload_encrypt_failed", "approval payload could not be encrypted")
		return true
	}
	now := time.Now().UTC()
	item := domain.ApprovalRequest{
		ID: id, Action: action, TargetID: targetID, Resource: resource, Summary: summary,
		RequesterID: identity.ID, RequesterName: identity.Name, Status: "pending",
		CreatedAt: now, ExpiresAt: now.Add(approvalLifetime), PayloadEncrypted: sealed,
	}
	if err := s.store.CreateApprovalRequest(item); err != nil {
		writeError(w, http.StatusInternalServerError, "approval_request_failed", err.Error())
		return true
	}
	s.recordAudit(r, "approval.request", id, action)
	writeJSON(w, http.StatusAccepted, map[string]any{"approval": item})
	return true
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	if err := s.store.ExpireApprovalRequests(time.Now().UTC()); err != nil {
		s.recordAudit(r, "approval.list", "approvals", "expiry_failed")
		writeError(w, http.StatusInternalServerError, "approval_expiry_failed", err.Error())
		return
	}
	identity, ok := requestAccessIdentity(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authenticated session required")
		return
	}
	requesterID := identity.ID
	if identity.Role == "admin" {
		requesterID = ""
	}
	items, err := s.store.ListApprovalRequests(100, requesterID)
	if err != nil {
		s.recordAudit(r, "approval.list", "approvals", "failed")
		writeError(w, http.StatusInternalServerError, "approval_read_failed", err.Error())
		return
	}
	s.recordAudit(r, "approval.list", "approvals", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleApproveApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	now := time.Now().UTC()
	if s.approvalVault == nil {
		writeError(w, http.StatusServiceUnavailable, "approval_encryption_unavailable", "approval Vault encryption is not initialized")
		return
	}
	if err := s.store.ExpireApprovalRequests(now); err != nil {
		writeError(w, http.StatusInternalServerError, "approval_expiry_failed", err.Error())
		return
	}
	claimed, err := s.store.ClaimApprovalRequest(id, s.auditActor(r), now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_claim_failed", err.Error())
		return
	}
	if !claimed {
		item, getErr := s.store.GetApprovalRequest(id)
		if getErr == sql.ErrNoRows {
			writeError(w, http.StatusNotFound, "approval_not_found", "approval request not found")
			return
		}
		if getErr != nil {
			writeError(w, http.StatusInternalServerError, "approval_read_failed", getErr.Error())
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{"approval": item, "error": map[string]string{
			"code": "approval_not_pending", "message": "approval request is expired or has already been reviewed",
		}})
		return
	}
	item, err := s.store.GetApprovalRequest(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_read_failed", err.Error())
		return
	}
	if !s.approvalRequesterActive(item.RequesterID, now) {
		_, _ = s.store.FinishApprovalRequest(id, "failed", "", "requester access token is no longer active", now)
		updated, _ := s.store.GetApprovalRequest(id)
		s.recordAudit(r, "approval.approve", id, "requester_inactive")
		writeJSON(w, http.StatusConflict, map[string]any{"approval": updated})
		return
	}
	payload, err := s.approvalVault.Decrypt("approval:"+id, item.PayloadEncrypted)
	if err != nil {
		_, _ = s.store.FinishApprovalRequest(id, "failed", "", "approval payload decryption failed", time.Now().UTC())
		writeError(w, http.StatusInternalServerError, "approval_payload_decrypt_failed", "approval payload could not be decrypted")
		return
	}
	defer zeroApprovalPayload(payload)
	status, body, resultID := s.executeApprovalAction(r, item, payload)
	finishedStatus := "approved"
	message := ""
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		finishedStatus = "failed"
		message = fmt.Sprintf("approved action returned HTTP %d", status)
	}
	_, finishErr := s.store.FinishApprovalRequest(id, finishedStatus, resultID, message, time.Now().UTC())
	if finishErr != nil {
		writeError(w, http.StatusInternalServerError, "approval_finish_failed", finishErr.Error())
		return
	}
	updated, err := s.store.GetApprovalRequest(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_read_failed", err.Error())
		return
	}
	result := "executed"
	if finishedStatus == "failed" {
		result = "execution_failed"
	}
	s.recordAudit(r, "approval.approve", id, result+":"+item.Action)
	writeJSON(w, http.StatusOK, map[string]any{"approval": updated, "execution": json.RawMessage(body)})
}

func (s *Server) handleRejectApproval(w http.ResponseWriter, r *http.Request) {
	if err := s.store.ExpireApprovalRequests(time.Now().UTC()); err != nil {
		writeError(w, http.StatusInternalServerError, "approval_expiry_failed", err.Error())
		return
	}
	var req struct {
		Comment string `json:"comment"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Comment = strings.TrimSpace(req.Comment)
	if len(req.Comment) > 500 {
		writeError(w, http.StatusBadRequest, "approval_comment_too_long", "approval comment cannot exceed 500 characters")
		return
	}
	rejected, err := s.store.RejectApprovalRequest(r.PathValue("id"), s.auditActor(r), req.Comment, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_reject_failed", err.Error())
		return
	}
	if !rejected {
		item, getErr := s.store.GetApprovalRequest(r.PathValue("id"))
		if getErr == sql.ErrNoRows {
			writeError(w, http.StatusNotFound, "approval_not_found", "approval request not found")
			return
		}
		if getErr != nil {
			writeError(w, http.StatusInternalServerError, "approval_read_failed", getErr.Error())
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{"approval": item})
		return
	}
	item, err := s.store.GetApprovalRequest(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_read_failed", err.Error())
		return
	}
	s.recordAudit(r, "approval.reject", item.ID, item.Action)
	writeJSON(w, http.StatusOK, map[string]any{"approval": item})
}

func (s *Server) approvalRequesterActive(id string, now time.Time) bool {
	items, err := s.store.ListAccessTokens()
	if err != nil {
		return false
	}
	for _, item := range items {
		if item.ID != id {
			continue
		}
		if item.RevokedAt != nil || (item.ExpiresAt != nil && !item.ExpiresAt.After(now)) {
			return false
		}
		return item.Role == "operator"
	}
	return false
}

func (s *Server) executeApprovalAction(r *http.Request, item domain.ApprovalRequest, payload []byte) (int, []byte, string) {
	method, path := http.MethodPost, "/"
	var handler http.HandlerFunc
	switch item.Action {
	case "acme.issue":
		path, handler = "/api/v1/acme/issue", s.handleIssueACME
	case "certificate.import":
		path, handler = "/api/v1/managed-certificates/import", s.handleImportManagedCertificate
	case "certificate.renew":
		path, handler = "/api/v1/managed-certificates/"+item.TargetID+"/renew", s.handleRenewManagedCertificate
	case "deployment.nginx":
		path, handler = "/api/v1/agents/"+item.TargetID+"/deployments/nginx", s.handleCreateNginxDeployment
	case "deployment.iis":
		path, handler = "/api/v1/agents/"+item.TargetID+"/deployments/iis", s.handleCreateIISDeployment
	case "deployment.retry":
		path, handler = "/api/v1/deployments/"+item.TargetID+"/retry", s.handleRetryDeployment
	case "renewal_policy.update":
		method, path, handler = http.MethodPut, "/api/v1/managed-certificates/"+item.TargetID+"/renewal-policy", s.handleSaveRenewalPolicy
	case "notification.settings.update":
		method, path, handler = http.MethodPut, "/api/v1/notifications/settings", s.handleSaveNotificationSettings
	case "agent.enrollment_token.create":
		path, handler = "/api/v1/agent/enrollment-tokens", s.handleCreateEnrollmentToken
	default:
		return http.StatusBadRequest, []byte(`{"error":{"code":"unsupported_approval_action","message":"approval action is not supported"}}`), ""
	}
	ctx := context.WithValue(r.Context(), accessIdentityKey{}, accessIdentity{
		ID: "bootstrap-admin", Name: "Bootstrap administrator", Role: "admin",
	})
	req := httptest.NewRequest(method, path, bytes.NewReader(payload)).WithContext(ctx)
	if item.TargetID != "" {
		req.SetPathValue("id", item.TargetID)
	}
	response := httptest.NewRecorder()
	handler(response, req)
	body := response.Body.Bytes()
	return response.Code, body, approvalResultID(body)
}

func approvalResultID(body []byte) string {
	var envelope map[string]json.RawMessage
	if json.Unmarshal(body, &envelope) != nil {
		return ""
	}
	for _, key := range []string{"jobId", "id"} {
		var value string
		if json.Unmarshal(envelope[key], &value) == nil && value != "" {
			return value
		}
	}
	for _, key := range []string{"task", "item"} {
		var value struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(envelope[key], &value) == nil && value.ID != "" {
			return value.ID
		}
	}
	return ""
}


func zeroApprovalPayload(payload []byte) {
	for i := range payload {
		payload[i] = 0
	}
}
