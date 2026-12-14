package server

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"time"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/certprobe"

	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/storage"
	"github.com/hwyc888/sslmanger/internal/webui"
)

type Server struct {
	store               *storage.Store
	adminToken          string
	enrollmentToken     string
	enrollmentTokenPath string
	ca                  *security.Authority
	allowPrivateProbe   bool
	version             string
	acmeService         *acme.Service
	notificationService *notifications.Service
	approvalVault       *security.Vault
	taskSigningKey      ed25519.PrivateKey
	taskSigningPublicKey ed25519.PublicKey
	taskSigningPublicKeyEncoded string
}

func New(store *storage.Store, adminToken, enrollmentToken, enrollmentTokenPath string, ca *security.Authority, allowPrivateProbe bool, version string) *Server {
	key, err := security.GenerateAgentTaskSigningKey()
	if err != nil {
		panic(err)
	}
	return NewWithTaskSigningKey(store, adminToken, enrollmentToken, enrollmentTokenPath, ca, allowPrivateProbe, version, key)
}

func NewWithTaskSigningKey(store *storage.Store, adminToken, enrollmentToken, enrollmentTokenPath string, ca *security.Authority, allowPrivateProbe bool, version string, taskSigningKey ed25519.PrivateKey) *Server {
	if len(taskSigningKey) != ed25519.PrivateKeySize {
		panic("invalid Agent task signing private key")
	}
	privateKey := append(ed25519.PrivateKey(nil), taskSigningKey...)
	publicKey := append(ed25519.PublicKey(nil), privateKey.Public().(ed25519.PublicKey)...)
	encodedPublicKey, err := security.EncodeAgentTaskSigningPublicKey(privateKey)
	if err != nil {
		panic(err)
	}
	return &Server{
		store: store, adminToken: adminToken, enrollmentToken: enrollmentToken,
		enrollmentTokenPath: enrollmentTokenPath, ca: ca, allowPrivateProbe: allowPrivateProbe,
		version: version, taskSigningKey: privateKey, taskSigningPublicKey: publicKey,
		taskSigningPublicKeyEncoded: encodedPublicKey,
	}
}

func (s *Server) SetACMEService(service *acme.Service) { s.acmeService = service }

func (s *Server) SetNotificationService(service *notifications.Service) { s.notificationService = service }

func (s *Server) SetApprovalVault(vault *security.Vault) { s.approvalVault = vault }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"version": s.version})
	})
	mux.HandleFunc("GET /api/v1/agent/ca", s.handleCACert)
	mux.HandleFunc("POST /api/v1/agent/enroll", s.handleEnroll)
	mux.Handle("POST /api/v1/agent/enrollment-tokens", s.requireAdmin(http.HandlerFunc(s.handleCreateEnrollmentToken)))
	mux.Handle("POST /api/v1/agent/heartbeat", s.requireAgent(http.HandlerFunc(s.handleHeartbeat)))
	mux.Handle("POST /api/v1/agent/tasks/poll", s.requireAgent(http.HandlerFunc(s.handlePollTasks)))
	mux.Handle("POST /api/v1/agent/tasks/{id}/certificate", s.requireAgent(http.HandlerFunc(s.handleGetAgentTaskCertificate)))
	mux.Handle("POST /api/v1/agent/tasks/{id}/complete", s.requireAgent(http.HandlerFunc(s.handleCompleteAgentTask)))
	mux.Handle("POST /api/v1/agents/{id}/tasks", s.requireAdmin(http.HandlerFunc(s.handleCreateAgentTask)))
	mux.Handle("POST /api/v1/agents/{id}/upgrade", s.requireOwner(http.HandlerFunc(s.handleCreateAgentUpgrade)))
	mux.Handle("POST /api/v1/agents/{id}/deployments/nginx", s.requireAdmin(http.HandlerFunc(s.handleCreateNginxDeployment)))
	mux.Handle("POST /api/v1/agents/{id}/deployments/iis", s.requireAdmin(http.HandlerFunc(s.handleCreateIISDeployment)))
	mux.Handle("GET /api/v1/agent-tasks", s.requireAdmin(http.HandlerFunc(s.handleListAgentTasks)))
	mux.Handle("GET /api/v1/deployments", s.requireAdmin(http.HandlerFunc(s.handleListDeployments)))
	mux.Handle("POST /api/v1/deployments/{id}/retry", s.requireAdmin(http.HandlerFunc(s.handleRetryDeployment)))
	mux.Handle("GET /api/v1/domain-groups", s.requireAdmin(http.HandlerFunc(s.handleListDomainGroups)))
	mux.Handle("POST /api/v1/domain-groups", s.requireAdmin(http.HandlerFunc(s.handleCreateDomainGroup)))
	mux.Handle("PUT /api/v1/domain-groups/{id}", s.requireAdmin(http.HandlerFunc(s.handleUpdateDomainGroup)))
	mux.Handle("DELETE /api/v1/domain-groups/{id}", s.requireAdmin(http.HandlerFunc(s.handleDeleteDomainGroup)))
	mux.Handle("GET /api/v1/domains", s.requireAdmin(http.HandlerFunc(s.handleListDomains)))
	mux.Handle("POST /api/v1/domains", s.requireAdmin(http.HandlerFunc(s.handleCreateDomain)))
	mux.Handle("POST /api/v1/domains/import/preview", s.requireAdmin(http.HandlerFunc(s.handlePreviewDomainImport)))
	mux.Handle("POST /api/v1/domains/import", s.requireAdmin(http.HandlerFunc(s.handleCommitDomainImport)))
	mux.Handle("PUT /api/v1/domains/batch", s.requireAdmin(http.HandlerFunc(s.handleBatchUpdateDomains)))
	mux.Handle("DELETE /api/v1/domains/batch", s.requireAdmin(http.HandlerFunc(s.handleBatchDeleteDomains)))
	mux.Handle("POST /api/v1/domains/batch-probe", s.requireAdmin(http.HandlerFunc(s.handleBatchProbeDomains)))
	mux.Handle("PUT /api/v1/domains/{id}", s.requireAdmin(http.HandlerFunc(s.handleUpdateDomain)))
	mux.Handle("DELETE /api/v1/domains/{id}", s.requireAdmin(http.HandlerFunc(s.handleDeleteDomain)))
	mux.Handle("POST /api/v1/domains/{id}/probe", s.requireAdmin(http.HandlerFunc(s.handleProbeDomain)))
	mux.Handle("GET /api/v1/certificates", s.requireAdmin(http.HandlerFunc(s.handleListCertificates)))
	mux.Handle("GET /api/v1/jobs/{id}", s.requireAdmin(http.HandlerFunc(s.handleGetJob)))
	mux.Handle("GET /api/v1/agents", s.requireAdmin(http.HandlerFunc(s.handleListAgents)))
	mux.Handle("POST /api/v1/acme/issue", s.requireAdmin(http.HandlerFunc(s.handleIssueACME)))
	mux.Handle("GET /api/v1/acme/providers", s.requireAdmin(http.HandlerFunc(s.handleListCustomACMEProviders)))
	mux.Handle("POST /api/v1/acme/providers/test", s.requireOwner(http.HandlerFunc(s.handleTestCustomACMEProvider)))
	mux.Handle("POST /api/v1/acme/dns-providers/test", s.requireOwner(http.HandlerFunc(s.handleTestDNSProviderPermissions)))
	mux.Handle("POST /api/v1/acme/providers", s.requireOwner(http.HandlerFunc(s.handleCreateCustomACMEProvider)))
	mux.Handle("PUT /api/v1/acme/providers/{id}", s.requireOwner(http.HandlerFunc(s.handleUpdateCustomACMEProvider)))
	mux.Handle("DELETE /api/v1/acme/providers/{id}", s.requireOwner(http.HandlerFunc(s.handleDeleteCustomACMEProvider)))
	mux.Handle("GET /api/v1/managed-certificates", s.requireAdmin(http.HandlerFunc(s.handleListManagedCertificates)))
	mux.Handle("GET /api/v1/managed-certificates/{id}", s.requireAdmin(http.HandlerFunc(s.handleGetManagedCertificate)))
	mux.Handle("GET /api/v1/managed-certificates/{id}/versions", s.requireAdmin(http.HandlerFunc(s.handleListManagedCertificateVersions)))

	mux.Handle("GET /api/v1/renewal-policies", s.requireAdmin(http.HandlerFunc(s.handleListRenewalPolicies)))
	mux.Handle("PUT /api/v1/managed-certificates/{id}/renewal-policy", s.requireAdmin(http.HandlerFunc(s.handleSaveRenewalPolicy)))
	mux.Handle("GET /api/v1/notifications/settings", s.requireOperator(http.HandlerFunc(s.handleGetNotificationSettings)))
	mux.Handle("PUT /api/v1/notifications/settings", s.requireAdmin(http.HandlerFunc(s.handleSaveNotificationSettings)))
	mux.Handle("POST /api/v1/notifications/test", s.requireAdmin(http.HandlerFunc(s.handleTestNotification)))
	mux.Handle("GET /api/v1/notifications/events", s.requireOperator(http.HandlerFunc(s.handleListNotificationEvents)))

	mux.Handle("GET /api/v1/approvals", s.requireAdmin(http.HandlerFunc(s.handleListApprovals)))
	mux.Handle("POST /api/v1/approvals/{id}/approve", s.requireOwner(http.HandlerFunc(s.handleApproveApproval)))
	mux.Handle("POST /api/v1/approvals/{id}/reject", s.requireOwner(http.HandlerFunc(s.handleRejectApproval)))
	mux.Handle("GET /api/v1/session", s.requireAdmin(http.HandlerFunc(s.handleGetSession)))
	mux.Handle("GET /api/v1/access-tokens", s.requireOwner(http.HandlerFunc(s.handleListAccessTokens)))
	mux.Handle("POST /api/v1/access-tokens", s.requireOwner(http.HandlerFunc(s.handleCreateAccessToken)))
	mux.Handle("DELETE /api/v1/access-tokens/{id}", s.requireOwner(http.HandlerFunc(s.handleRevokeAccessToken)))
	mux.Handle("GET /api/v1/audit-logs", s.requireOwner(http.HandlerFunc(s.handleListAuditLogs)))
	mux.Handle("POST /api/v1/managed-certificates/{id}/renew", s.requireAdmin(http.HandlerFunc(s.handleRenewManagedCertificate)))
	mux.Handle("POST /api/v1/managed-certificates/import", s.requireAdmin(http.HandlerFunc(s.handleImportManagedCertificate)))
	mux.Handle("GET /api/v1/managed-certificates/{id}/download", s.requireOwner(http.HandlerFunc(s.handleDownloadManagedCertificate)))
	mux.Handle("GET /", webui.Handler())
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

type accessIdentity struct {
	ID string
	Name string
	Role string
	AgentIDs []string
	CertificateIDs []string
	DomainIDs []string
	Scoped bool
}
type accessIdentityKey struct{}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		header := r.Header.Get("Authorization")
		if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
			writeError(w, http.StatusUnauthorized, "unauthorized", "valid bearer token required")
			return
		}
		token := header[len(prefix):]
		if security.ConstantTimeEqual(token, s.adminToken) {
			ctx := context.WithValue(r.Context(), accessIdentityKey{}, accessIdentity{ID:"bootstrap-admin",Name:"Bootstrap administrator",Role:"admin"})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		item, err := s.store.AuthenticateAccessToken(security.TokenHash(token), time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "valid active access token required")
			return
		}
		ctx := context.WithValue(r.Context(), accessIdentityKey{}, accessIdentity{
			ID: item.ID, Name: item.Name, Role: item.Role,
			AgentIDs: item.AgentIDs, CertificateIDs: item.CertificateIDs, DomainIDs: item.DomainIDs, Scoped: item.Scoped,
		})
		authenticatedRequest := r.WithContext(ctx)
		if item.Role == "viewer" && r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.recordAudit(authenticatedRequest, "access.denied", r.URL.Path, "viewer_read_only")
			writeError(w, http.StatusForbidden, "read_only_role", "viewer role is read-only")
			return
		}
		next.ServeHTTP(w, authenticatedRequest)
	})
}

func accessScopeAllows(identity accessIdentity, agentID, certificateID string) bool {
	if identity.Role == "admin" || !identity.Scoped {
		return true
	}
	agentAllowed := len(identity.AgentIDs) == 0
	for _, id := range identity.AgentIDs {
		if id == agentID { agentAllowed = true; break }
	}
	certificateAllowed := len(identity.CertificateIDs) == 0
	for _, id := range identity.CertificateIDs {
		if id == certificateID { certificateAllowed = true; break }
	}
	return agentAllowed && certificateAllowed
}

func (s *Server) requireDeploymentScope(w http.ResponseWriter, r *http.Request, agentID, certificateID string) bool {
	identity, ok := r.Context().Value(accessIdentityKey{}).(accessIdentity)
	if !ok || !accessScopeAllows(identity, agentID, certificateID) {
		s.recordAudit(r, "access.denied", r.URL.Path, "deployment_scope_denied")
		writeError(w, http.StatusForbidden, "deployment_scope_denied", "access token is not scoped for this Agent and certificate")
		return false
	}
	return true
}

func (s *Server) requireOwner(next http.Handler) http.Handler {
	return s.requireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := r.Context().Value(accessIdentityKey{}).(accessIdentity)
		if !ok || identity.Role != "admin" {
			s.recordAudit(r, "access.denied", r.URL.Path, "bootstrap_admin_required")
			writeError(w, http.StatusForbidden, "owner_required", "bootstrap administrator permission required")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func (s *Server) requireOperator(next http.Handler) http.Handler {
	return s.requireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := r.Context().Value(accessIdentityKey{}).(accessIdentity)
		if !ok || (identity.Role != "admin" && identity.Role != "operator") {
			s.recordAudit(r, "access.denied", r.URL.Path, "operator_required")
			writeError(w, http.StatusForbidden, "operator_required", "operator or bootstrap administrator permission required")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func (s *Server) requireAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
			writeError(w, http.StatusUnauthorized, "agent_mtls_required", "verified agent client certificate required")
			return
		}
		id := r.TLS.PeerCertificates[0].Subject.CommonName
		if id == "" {
			writeError(w, http.StatusUnauthorized, "invalid_agent_certificate", "agent identity missing")
			return
		}
		if _, err := s.store.GetAgent(id); err != nil {
			writeError(w, http.StatusUnauthorized, "unknown_agent", "agent is not registered")
			return
		}
		r.Header.Set("X-SSLGuard-Agent-ID", id)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) runProbe(jobID string, dID string, host string, port int, sni, actor string) {
	job, err := s.store.GetJob(jobID)
	if err != nil {
		return
	}
	job.Status = "running"
	job.UpdatedAt = time.Now().UTC()
	_ = s.store.UpdateJob(job)
	ctx, cancel := timeouts(15 * time.Second)
	defer cancel()
	result, err := certprobe.Probe(ctx, host, port, sni, s.allowPrivateProbe)
	if err != nil {
		_ = s.store.MarkProbeError(dID, err.Error())
		job.Status = "failed"
		job.Error = err.Error()
		job.UpdatedAt = time.Now().UTC()
		_ = s.store.UpdateJob(job)
		s.recordAuditAs(actor, "domain.probe.complete", dID, "failed")
		return
	}
	cert := result.Certificate
	cert.DomainID = dID
	if err = s.store.SaveProbe(dID, cert); err != nil {
		job.Status = "failed"
		job.Error = err.Error()
	} else {
		job.Status = "succeeded"
		job.Result = cert
	}
	job.UpdatedAt = time.Now().UTC()
	_ = s.store.UpdateJob(job)
	s.recordAuditAs(actor, "domain.probe.complete", dID, job.Status)
}


// Kept as small wrappers so the asynchronous job runner remains independent of HTTP handlers.
func timeouts(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
