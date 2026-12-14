package server

import (
	"encoding/json"
	"net/http"
	"strings"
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
	DomainIDs []string `json:"domainIds,omitempty"`
}


func requestAccessIdentity(r *http.Request) (accessIdentity, bool) {
	identity, ok := r.Context().Value(accessIdentityKey{}).(accessIdentity)
	return identity, ok
}

func certificateScopeAllows(identity accessIdentity, certificateID string) bool {
	if identity.Role == "admin" || !identity.Scoped || len(identity.CertificateIDs) == 0 { return true }
	for _, id := range identity.CertificateIDs { if id == certificateID { return true } }
	return false
}

func agentScopeAllows(identity accessIdentity, agentID string) bool {
	if identity.Role == "admin" || !identity.Scoped || len(identity.AgentIDs) == 0 { return true }
	for _, id := range identity.AgentIDs { if id == agentID { return true } }
	return false
}

func domainScopeAllows(identity accessIdentity, domainID string) bool {
	if identity.Role == "admin" || !identity.Scoped || len(identity.DomainIDs) == 0 { return true }
	for _, id := range identity.DomainIDs { if id == domainID { return true } }
	return false
}

func (s *Server) requireAgentScope(w http.ResponseWriter, r *http.Request, agentID string) bool {
	identity, ok := requestAccessIdentity(r)
	if !ok || !agentScopeAllows(identity, agentID) {
		s.recordAudit(r, "access.denied", r.URL.Path, "agent_scope_denied")
		writeError(w, http.StatusForbidden, "agent_scope_denied", "access token is not scoped for this Agent")
		return false
	}
	return true
}

func (s *Server) requireCertificateScope(w http.ResponseWriter, r *http.Request, certificateID string) bool {
	identity, ok := requestAccessIdentity(r)
	if !ok || !certificateScopeAllows(identity, certificateID) {
		s.recordAudit(r, "access.denied", r.URL.Path, "certificate_scope_denied")
		writeError(w, http.StatusForbidden, "certificate_scope_denied", "access token is not scoped for this certificate")
		return false
	}
	return true
}

func (s *Server) requireGlobalResourceScope(w http.ResponseWriter, r *http.Request) bool {
	identity, ok := requestAccessIdentity(r)
	if !ok || (identity.Role != "admin" && identity.Scoped) {
		s.recordAudit(r, "access.denied", r.URL.Path, "global_resource_scope_denied")
		writeError(w, http.StatusForbidden, "global_resource_scope_denied", "scoped access tokens cannot modify unassigned global resources")
		return false
	}
	return true
}

func (s *Server) filterManagedCertificates(r *http.Request, items []domain.ManagedCertificate) []domain.ManagedCertificate {
	identity, ok := requestAccessIdentity(r)
	if !ok || identity.Role == "admin" || !identity.Scoped || len(identity.CertificateIDs) == 0 { return items }
	filtered := make([]domain.ManagedCertificate, 0, len(items))
	for _, item := range items { if certificateScopeAllows(identity, item.ID) { filtered = append(filtered, item) } }
	return filtered
}

func hostMatchesCertificateScope(host string, certificates []domain.ManagedCertificate) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, certificate := range certificates {
		for _, name := range certificate.Domains {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			if host == name || (strings.HasPrefix(name, "*.") && strings.HasSuffix(host, name[1:]) && len(host) > len(name)-1) { return true }
		}
	}
	return false
}

func (s *Server) filterDomainsByAccessScope(r *http.Request, domains []domain.Domain) ([]domain.Domain, error) {
	identity, ok := requestAccessIdentity(r)
	if !ok || identity.Role == "admin" || !identity.Scoped || (len(identity.DomainIDs) == 0 && len(identity.CertificateIDs) == 0) { return domains, nil }
	var certificates []domain.ManagedCertificate
	if len(identity.CertificateIDs) > 0 {
		var err error
		certificates, err = s.store.ListManagedCertificates()
		if err != nil { return nil, err }
		certificates = s.filterManagedCertificates(r, certificates)
	}
	filtered := make([]domain.Domain, 0, len(domains))
	for _, item := range domains {
		if len(identity.DomainIDs) > 0 && !domainScopeAllows(identity, item.ID) { continue }
		if len(identity.CertificateIDs) > 0 && !hostMatchesCertificateScope(item.Hostname, certificates) && !hostMatchesCertificateScope(item.SNI, certificates) { continue }
		filtered = append(filtered, item)
	}
	return filtered, nil
}

func (s *Server) requireDomainIDScope(w http.ResponseWriter, r *http.Request, domainID string) bool {
	identity, ok := requestAccessIdentity(r)
	if !ok || (identity.Role != "admin" && identity.Scoped && (len(identity.DomainIDs) == 0 || !domainScopeAllows(identity, domainID))) {
		s.recordAudit(r, "access.denied", r.URL.Path, "domain_scope_denied")
		writeError(w, http.StatusForbidden, "domain_scope_denied", "access token is not scoped for this domain")
		return false
	}
	return true
}

func (s *Server) requireDomainScope(w http.ResponseWriter, r *http.Request, item domain.Domain) bool {
	if !s.requireDomainIDScope(w, r, item.ID) {
		return false
	}
	identity, _ := requestAccessIdentity(r)
	if identity.Role == "admin" || !identity.Scoped || len(identity.CertificateIDs) == 0 {
		return true
	}
	allowed, err := s.filterDomainsByAccessScope(r, []domain.Domain{item})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return false
	}
	if len(allowed) == 0 {
		s.recordAudit(r, "access.denied", r.URL.Path, "domain_scope_denied")
		writeError(w, http.StatusForbidden, "domain_scope_denied", "access token is not scoped for this domain")
		return false
	}
	return true
}

func (s *Server) taskInAccessScope(r *http.Request, task domain.AgentTask) bool {
	identity, ok := requestAccessIdentity(r)
	if !ok { return false }
	if task.Kind != "nginx.deploy" && task.Kind != "iis.deploy" {
		return agentScopeAllows(identity, task.AgentID) && len(identity.CertificateIDs) == 0
	}
	var payload struct { CertificateID string `json:"certificateId"` }
	if err := json.Unmarshal(task.Payload, &payload); err != nil { return false }
	return agentScopeAllows(identity, task.AgentID) && certificateScopeAllows(identity, payload.CertificateID)
}

func (s *Server) handleListAccessTokens(w http.ResponseWriter,r *http.Request){
	items,err:=s.store.ListAccessTokens()
	if err!=nil{s.recordAudit(r,"access_token.list","access-tokens","failed");writeError(w,http.StatusInternalServerError,"storage_error",err.Error());return}
	s.recordAudit(r,"access_token.list","access-tokens","success")
	writeJSON(w,http.StatusOK,map[string]any{"items":items})
}

func (s *Server) handleCreateAccessToken(w http.ResponseWriter,r *http.Request){
	var req createAccessTokenRequest
	if err:=decodeJSON(w,r,&req);err!=nil{writeError(w,http.StatusBadRequest,"invalid_json",err.Error());return}
	if req.Name==""||len(req.Name)>80||(req.Role!="operator"&&req.Role!="viewer"){
		writeError(w,http.StatusBadRequest,"invalid_access_token","name (1-80 chars) and role operator/viewer are required");return
	}
	if req.ExpiresInDays<0||req.ExpiresInDays>3650{writeError(w,http.StatusBadRequest,"invalid_expiry","expiresInDays must be between 0 and 3650");return}
	if len(req.AgentIDs)+len(req.CertificateIDs)+len(req.DomainIDs) > 100 {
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
	for _, domainID := range req.DomainIDs {
		if _, err := s.store.GetDomain(domainID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_domain_scope", "one or more scoped domains do not exist")
			return
		}
	}
	token,err:=security.RandomToken();if err!=nil{writeError(w,http.StatusInternalServerError,"token_error",err.Error());return}
	id,err:=security.NewID();if err!=nil{writeError(w,http.StatusInternalServerError,"id_error",err.Error());return}
	now:=time.Now().UTC()
	item:=domain.AccessToken{ID:id,Name:req.Name,Role:req.Role,AgentIDs:req.AgentIDs,CertificateIDs:req.CertificateIDs,DomainIDs:req.DomainIDs,Scoped:len(req.AgentIDs)+len(req.CertificateIDs)+len(req.DomainIDs)>0,CreatedAt:now}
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
	if err!=nil{s.recordAudit(r,"audit_log.read","audit-logs","failed");writeError(w,http.StatusInternalServerError,"audit_read_failed",err.Error());return}
	s.recordAudit(r,"audit_log.read","audit-logs","success")
	writeJSON(w,http.StatusOK,map[string]any{"items":items})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	identity, ok := r.Context().Value(accessIdentityKey{}).(accessIdentity)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authenticated session required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": identity.ID,
		"name": identity.Name,
		"role": identity.Role,
		"scoped": identity.Scoped,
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
