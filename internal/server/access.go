package server

import (
	"net/http"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
)

type createAccessTokenRequest struct {
	Name string `json:"name"`
	Role string `json:"role"`
	ExpiresInDays int `json:"expiresInDays"`
	AgentIDs []string `json:"agentIds,omitempty"`
	CertificateIDs []string `json:"certificateIds,omitempty"`
}

func (s *Server) handleListAccessTokens(w http.ResponseWriter,r *http.Request){
	items,err:=s.store.ListAccessTokens()
	if err!=nil{writeError(w,http.StatusInternalServerError,"storage_error",err.Error());return}
	writeJSON(w,http.StatusOK,map[string]any{"items":items})
}

func (s *Server) handleCreateAccessToken(w http.ResponseWriter,r *http.Request){
	var req createAccessTokenRequest
	if err:=decodeJSON(w,r,&req);err!=nil{writeError(w,http.StatusBadRequest,"invalid_json",err.Error());return}
	if req.Name==""||len(req.Name)>80||(req.Role!="operator"&&req.Role!="viewer"){
		writeError(w,http.StatusBadRequest,"invalid_access_token","name (1-80 chars) and role operator/viewer are required");return
	}
	if req.ExpiresInDays<0||req.ExpiresInDays>3650{writeError(w,http.StatusBadRequest,"invalid_expiry","expiresInDays must be between 0 and 3650");return}
	if len(req.AgentIDs)+len(req.CertificateIDs) > 100 {
		writeError(w, http.StatusBadRequest, "scope_too_large", "access token scope cannot exceed 100 resources")
		return
	}
	for _, agentID := range req.AgentIDs {
		if _, err := s.store.GetAgent(agentID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_agent_scope", "one or more scoped Agents do not exist")
			return
		}
	}
	for _, certificateID := range req.CertificateIDs {
		if _, err := s.store.GetManagedCertificate(certificateID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_certificate_scope", "one or more scoped certificates do not exist")
			return
		}
	}
	token,err:=security.RandomToken();if err!=nil{writeError(w,http.StatusInternalServerError,"token_error",err.Error());return}
	id,err:=security.NewID();if err!=nil{writeError(w,http.StatusInternalServerError,"id_error",err.Error());return}
	now:=time.Now().UTC()
	item:=domain.AccessToken{ID:id,Name:req.Name,Role:req.Role,AgentIDs:req.AgentIDs,CertificateIDs:req.CertificateIDs,Scoped:len(req.AgentIDs)+len(req.CertificateIDs)>0,CreatedAt:now}
	if req.ExpiresInDays>0{expires:=now.Add(time.Duration(req.ExpiresInDays)*24*time.Hour);item.ExpiresAt=&expires}
	if err=s.store.CreateAccessToken(item,security.TokenHash(token));err!=nil{writeError(w,http.StatusInternalServerError,"token_store_failed",err.Error());return}
	s.recordAudit(r, "access_token.create", id, req.Role)
	writeJSON(w,http.StatusCreated,map[string]any{"item":item,"token":token})
}

func (s *Server) handleRevokeAccessToken(w http.ResponseWriter,r *http.Request){
	id:=r.PathValue("id")
	updated,err:=s.store.RevokeAccessToken(id,time.Now().UTC())
	if err!=nil{writeError(w,http.StatusInternalServerError,"token_revoke_failed",err.Error());return}
	if !updated{writeError(w,http.StatusNotFound,"token_not_found","active access token not found");return}
	s.recordAudit(r, "access_token.revoke", id, "success")
	writeJSON(w,http.StatusOK,map[string]string{"status":"revoked"})
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter,r *http.Request){
	items,err:=s.store.ListAuditLogs(200)
	if err!=nil{writeError(w,http.StatusInternalServerError,"audit_read_failed",err.Error());return}
	writeJSON(w,http.StatusOK,map[string]any{"items":items})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	identity, ok := r.Context().Value(accessIdentityKey{}).(accessIdentity)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authenticated session required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":   identity.ID,
		"name": identity.Name,
		"role": identity.Role,
	})
}


func (s *Server) auditActor(r *http.Request) string {
	if identity, ok := r.Context().Value(accessIdentityKey{}).(accessIdentity); ok {
		if identity.Role == "admin" {
			return "bootstrap-admin"
		}
		if identity.Name != "" {
			return identity.Role + ":" + identity.Name
		}
		return identity.Role + ":" + identity.ID
	}
	return "system"
}

func (s *Server) recordAudit(r *http.Request, action, resource, result string) {
	s.recordAuditAs(s.auditActor(r), action, resource, result)
}

func (s *Server) recordAuditAs(actor, action, resource, result string) {
	if actor == "" {
		actor = "system"
	}
	_ = s.store.WriteAudit(actor, action, resource, result, time.Now().UTC())
}
