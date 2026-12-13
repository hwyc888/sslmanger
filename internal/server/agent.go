package server

import (
	"net/http"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"encoding/json"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

type enrollRequest struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	CSRPEM string `json:"csrPem"`
}

type heartbeatRequest struct {
	Version string `json:"version"`
}

type createEnrollmentTokenResponse struct {
	Token string `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (s *Server) handleCACert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(s.ca.PEM)
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		writeError(w, http.StatusUnauthorized, "invalid_enrollment_token", "valid one-time enrollment token required")
		return
	}
	var req enrollRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 128 {
		writeError(w, http.StatusBadRequest, "invalid_name", "agent name is required and must be at most 128 characters")
		return
	}
	if req.OS == "" {
		req.OS = runtime.GOOS
	}
	if req.Arch == "" {
		req.Arch = runtime.GOARCH
	}
	if req.CSRPEM == "" {
		writeError(w, http.StatusBadRequest, "missing_csr", "CSR is required")
		return
	}
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	certPEM, err := security.IssueAgentCertificate([]byte(req.CSRPEM), id, s.ca)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_csr", err.Error())
		return
	}
	consumed, err := s.store.ConsumeEnrollmentToken(security.TokenHash(header[len(prefix):]))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if !consumed {
		writeError(w, http.StatusUnauthorized, "invalid_enrollment_token", "token is invalid, expired, or already used")
		return
	}
	now := time.Now().UTC()
	a := domain.Agent{ID: id, Name: req.Name, OS: req.OS, Arch: req.Arch, Version: "", Status: "online", LastSeen: now, CreatedAt: now}
	if err = s.store.CreateAgent(a); err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAuditAs("enrollment-token", "agent.enroll", id, "success")
	if security.ConstantTimeEqual(header[len(prefix):], s.enrollmentToken) && s.enrollmentTokenPath != "" {
		_ = os.Remove(s.enrollmentTokenPath)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"agentId": id, "clientCertificatePem": string(certPEM), "agentCACertificatePem": string(s.ca.PEM), "expiresAt": now.AddDate(1, 0, 0)})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-SSLGuard-Agent-ID")
	var req heartbeatRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := s.store.TouchAgent(id, req.Version); err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "serverTime": time.Now().UTC()})
}

type nginxDeploymentRequest struct {
	CertificateID string `json:"certificateId"`
	ServerName    string `json:"serverName"`
	VerifyAddress string `json:"verifyAddress,omitempty"`
	VerifyPort    int    `json:"verifyPort,omitempty"`
}

type nginxDeploymentPayload struct {
	CertificateID string `json:"certificateId"`
	ServerName    string `json:"serverName"`
	VerifyAddress string `json:"verifyAddress"`
	VerifyPort    int    `json:"verifyPort"`
}

type iisDeploymentRequest struct {
	CertificateID string `json:"certificateId"`
	SiteName string `json:"siteName"`
	ServerName string `json:"serverName"`
	HTTPSPort int `json:"httpsPort"`
	VerifyAddress string `json:"verifyAddress,omitempty"`
	VerifyPort int `json:"verifyPort,omitempty"`
}

type iisDeploymentPayload struct {
	CertificateID string `json:"certificateId"`
	SiteName string `json:"siteName"`
	ServerName string `json:"serverName"`
	HTTPSPort int `json:"httpsPort"`
	VerifyAddress string `json:"verifyAddress"`
	VerifyPort int `json:"verifyPort"`
}

type agentTaskCertificateRequest struct {
	LeaseToken string `json:"leaseToken"`
}

type createAgentTaskRequest struct {
	Kind string `json:"kind"`
}

type createAgentUpgradeRequest struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type agentUpgradePayload struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

const minimumAgentUpdaterVersion = "0.7.0"

type agentTaskDelivery struct {
	ID             string          `json:"id"`
	AgentID        string          `json:"agentId"`
	Kind           string          `json:"kind"`
	Payload        json.RawMessage `json:"payload"`
	CreatedAt      time.Time       `json:"createdAt"`
	Signature      string          `json:"signature"`
	Attempts       int             `json:"attempts"`
	LeaseToken     string          `json:"leaseToken"`
	LeaseExpiresAt *time.Time      `json:"leaseExpiresAt,omitempty"`
}

type completeAgentTaskRequest struct {
	LeaseToken string          `json:"leaseToken"`
	Status     string          `json:"status"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`
}

func (s *Server) createAgentTask(task domain.AgentTask) error {
	signature, err := security.SignAgentTask(
		s.taskSigningKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt,
	)
	if err != nil {
		return err
	}
	task.Signature = signature
	return s.store.CreateAgentTask(task)
}

func (s *Server) verifyAgentTaskSignature(task domain.AgentTask) bool {
	return security.VerifyAgentTaskSignature(
		s.taskSigningPublicKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt, task.Signature,
	)
}

func (s *Server) handleCreateNginxDeployment(w http.ResponseWriter, r *http.Request) {
	if s.acmeService == nil {
		writeError(w, http.StatusServiceUnavailable, "certificate_service_unavailable", "certificate service is not initialized")
		return
	}
	var req nginxDeploymentRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	agentID := r.PathValue("id")
	if !s.requireDeploymentScope(w, r, agentID, req.CertificateID) {
		return
	}
	agent, err := s.store.GetAgent(agentID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "agent_not_found", "agent not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if !strings.EqualFold(agent.OS, "linux") {
		writeError(w, http.StatusBadRequest, "unsupported_agent_os", "Nginx deployment currently requires a Linux Agent")
		return
	}
	cert, err := s.store.GetManagedCertificate(req.CertificateID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "certificate_not_found", "managed certificate not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if cert.Status != "active" {
		writeError(w, http.StatusBadRequest, "certificate_not_active", "only active managed certificates can be deployed")
		return
	}
	now := time.Now().UTC()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		writeError(w, http.StatusBadRequest, "certificate_not_valid", "managed certificate is not currently valid")
		return
	}
	serverName, err := domain.NormalizeHostname(req.ServerName)
	if err != nil || strings.HasPrefix(serverName, "*.") {
		writeError(w, http.StatusBadRequest, "invalid_server_name", "a concrete certificate hostname is required")
		return
	}
	block, _ := pem.Decode(cert.CertificatePEM)
	if block == nil || block.Type != "CERTIFICATE" {
		writeError(w, http.StatusBadRequest, "invalid_certificate", "managed certificate PEM is invalid")
		return
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.VerifyHostname(serverName) != nil {
		writeError(w, http.StatusBadRequest, "certificate_name_mismatch", "managed certificate does not cover the selected server name")
		return
	}
	verifyAddress := strings.TrimSpace(req.VerifyAddress)
	if verifyAddress == "" {
		verifyAddress = "127.0.0.1"
	}
	verifyAddress, err = domain.NormalizeHostname(verifyAddress)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_verify_address", "verification address must be a hostname or IP address without a scheme or port")
		return
	}
	verifyPort := req.VerifyPort
	if verifyPort == 0 {
		verifyPort = 443
	}
	if err = domain.ValidatePort(verifyPort); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_verify_port", err.Error())
		return
	}
	payload, err := json.Marshal(nginxDeploymentPayload{
		CertificateID: cert.ID, ServerName: serverName, VerifyAddress: verifyAddress, VerifyPort: verifyPort,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "task_payload_error", err.Error())
		return
	}
	if s.submitApproval(w, r, "deployment.nginx", agentID, agentID+"/"+cert.ID, "Deploy "+strings.Join(cert.Domains, ", ")+" to Nginx Agent "+agent.Name, req) { return }
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	task := domain.AgentTask{
		ID: id, AgentID: agentID, Kind: "nginx.deploy", Payload: payload,
		Status: "queued", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}
	if err = s.createAgentTask(task); err != nil {
		writeError(w, http.StatusInternalServerError, "task_create_failed", err.Error())
		return
	}
	s.recordAudit(r, "nginx.deploy", agentID+"/"+cert.ID, "queued")
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}


func (s *Server) handleCreateIISDeployment(w http.ResponseWriter, r *http.Request) {
	if s.acmeService == nil {
		writeError(w, http.StatusServiceUnavailable, "certificate_service_unavailable", "certificate service is not initialized")
		return
	}
	var req iisDeploymentRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	agentID := r.PathValue("id")
	if !s.requireDeploymentScope(w, r, agentID, req.CertificateID) {
		return
	}
	if _, err := s.validateIISDeployment(agentID, req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_deployment_target", err.Error())
		return
	}
	if s.submitApproval(w, r, "deployment.iis", agentID, agentID+"/"+req.CertificateID+"/"+req.SiteName, "Deploy certificate "+req.CertificateID+" to IIS site "+req.SiteName, req) { return }
	task, err := s.queueIISDeploymentTask(agentID, req)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "deployment_target_not_found", err.Error())
		} else {
			writeError(w, http.StatusBadRequest, "invalid_deployment_target", err.Error())
		}
		return
	}
	s.recordAudit(r, "iis.deploy", agentID+"/"+req.CertificateID+"/"+req.SiteName, "queued")
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) validateIISDeployment(agentID string, req iisDeploymentRequest) (iisDeploymentPayload, error) {
	agent, err := s.store.GetAgent(agentID)
	if err != nil { return iisDeploymentPayload{}, fmt.Errorf("load deployment Agent: %w", err) }
	if !strings.EqualFold(agent.OS, "windows") { return iisDeploymentPayload{}, errors.New("IIS deployment requires a Windows Agent") }
	cert, err := s.store.GetManagedCertificate(req.CertificateID)
	if err != nil { return iisDeploymentPayload{}, fmt.Errorf("load managed certificate: %w", err) }
	if cert.Status != "active" { return iisDeploymentPayload{}, errors.New("only active managed certificates can be deployed") }
	now := time.Now().UTC()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) { return iisDeploymentPayload{}, errors.New("managed certificate is not currently valid") }
	siteName := strings.TrimSpace(req.SiteName)
	if siteName == "" || len(siteName) > 128 || strings.ContainsAny(siteName, "\x00\r\n") {
		return iisDeploymentPayload{}, errors.New("a valid IIS site name is required (maximum 128 characters)")
	}
	serverName, err := domain.NormalizeHostname(req.ServerName)
	if err != nil || strings.HasPrefix(serverName, "*.") { return iisDeploymentPayload{}, errors.New("a concrete certificate hostname is required") }
	block, _ := pem.Decode(cert.CertificatePEM)
	if block == nil || block.Type != "CERTIFICATE" { return iisDeploymentPayload{}, errors.New("managed certificate PEM is invalid") }
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.VerifyHostname(serverName) != nil { return iisDeploymentPayload{}, errors.New("managed certificate does not cover the selected server name") }
	httpsPort := req.HTTPSPort
	if httpsPort == 0 { httpsPort = 443 }
	if err = domain.ValidatePort(httpsPort); err != nil { return iisDeploymentPayload{}, err }
	verifyAddress := strings.TrimSpace(req.VerifyAddress)
	if verifyAddress == "" { verifyAddress = "127.0.0.1" }
	verifyAddress, err = domain.NormalizeHostname(verifyAddress)
	if err != nil { return iisDeploymentPayload{}, errors.New("verification address must be a hostname or IP address without a scheme or port") }
	verifyPort := req.VerifyPort
	if verifyPort == 0 { verifyPort = httpsPort }
	if err = domain.ValidatePort(verifyPort); err != nil { return iisDeploymentPayload{}, err }
	return iisDeploymentPayload{
		CertificateID: cert.ID, SiteName: siteName, ServerName: serverName,
		HTTPSPort: httpsPort, VerifyAddress: verifyAddress, VerifyPort: verifyPort,
	}, nil
}

func (s *Server) queueIISDeploymentTask(agentID string, req iisDeploymentRequest) (domain.AgentTask, error) {
	payload, err := s.validateIISDeployment(agentID, req)
	if err != nil { return domain.AgentTask{}, err }
	raw, err := json.Marshal(payload)
	if err != nil { return domain.AgentTask{}, err }
	id, err := security.NewID()
	if err != nil { return domain.AgentTask{}, err }
	now := time.Now().UTC()
	task := domain.AgentTask{
		ID: id, AgentID: agentID, Kind: "iis.deploy", Payload: raw,
		Status: "queued", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.createAgentTask(task); err != nil { return domain.AgentTask{}, err }
	return task, nil
}

func (s *Server) handleGetAgentTaskCertificate(w http.ResponseWriter, r *http.Request) {
	agentID := r.Header.Get("X-SSLGuard-Agent-ID")
	taskID := r.PathValue("id")
	if s.acmeService == nil {
		s.recordAuditAs("agent:"+agentID, "certificate.private_key.deliver", taskID, "service_unavailable")
		writeError(w, http.StatusServiceUnavailable, "certificate_service_unavailable", "certificate service is not initialized")
		return
	}
	var req agentTaskCertificateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.LeaseToken == "" {
		writeError(w, http.StatusBadRequest, "lease_token_required", "task lease token is required")
		return
	}
	task, err := s.store.GetAgentTaskForLease(agentID, taskID, req.LeaseToken, time.Now().UTC())
	if err != nil {
		s.recordAuditAs("agent:"+agentID, "certificate.private_key.deliver", taskID, "lease_denied")
		writeError(w, http.StatusConflict, "task_lease_invalid", "task lease is expired, invalid, or belongs to another agent")
		return
	}
	if !s.verifyAgentTaskSignature(task) {
		s.recordAuditAs("agent:"+agentID, "certificate.private_key.deliver", taskID, "task_signature_invalid")
		writeError(w, http.StatusConflict, "task_signature_invalid", "stored deployment task signature is invalid")
		return
	}
	kind, payloadJSON := task.Kind, task.Payload
	if kind != "nginx.deploy" && kind != "iis.deploy" {
		s.recordAuditAs("agent:"+agentID, "certificate.private_key.deliver", taskID, "unsupported_task")
		writeError(w, http.StatusBadRequest, "unsupported_task_kind", "certificate material is available only for an active Nginx or IIS deployment task")
		return
	}
	var payload nginxDeploymentPayload
	if err = json.Unmarshal(payloadJSON, &payload); err != nil {
		s.recordAuditAs("agent:"+agentID, "certificate.private_key.deliver", taskID, "invalid_payload")
		writeError(w, http.StatusInternalServerError, "task_payload_invalid", "stored deployment task payload is invalid")
		return
	}
	cert, err := s.store.GetManagedCertificate(payload.CertificateID)
	if err != nil {
		s.recordAuditAs("agent:"+agentID, "certificate.private_key.deliver", taskID, "certificate_not_found")
		writeError(w, http.StatusNotFound, "certificate_not_found", "managed certificate is no longer available")
		return
	}
	bundle, err := s.acmeService.GetBundle(cert.ID)
	if err != nil {
		s.recordAuditAs("agent:"+agentID, "certificate.private_key.deliver", taskID, "material_unavailable")
		writeError(w, http.StatusInternalServerError, "certificate_material_unavailable", "unable to retrieve managed certificate material")
		return
	}
	s.recordAuditAs("agent:"+agentID, "certificate.private_key.deliver", taskID, "success")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"certificatePem": string(bundle.CertificatePEM),
		"privateKeyPem": string(bundle.PrivateKeyPEM),
		"fingerprintSha256": cert.FingerprintSHA256,
	})
}

func (s *Server) handleCreateAgentTask(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	if !s.requireAgentScope(w, r, agentID) { return }
	var req createAgentTaskRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Kind != "agent.ping" {
		writeError(w, http.StatusBadRequest, "unsupported_task_kind", "only the safe agent.ping task is currently supported")
		return
	}
	if _, err := s.store.GetAgent(agentID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "agent_not_found", "agent not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	now := time.Now().UTC()
	task := domain.AgentTask{
		ID: id, AgentID: agentID, Kind: req.Kind, Payload: json.RawMessage("{}"),
		Status: "queued", MaxAttempts: 3, CreatedAt: now, UpdatedAt: now,
	}
	if err = s.createAgentTask(task); err != nil {
		writeError(w, http.StatusInternalServerError, "task_create_failed", err.Error())
		return
	}
	s.recordAudit(r, "agent.task.create", agentID+"/"+req.Kind, "queued")
	writeJSON(w, http.StatusCreated, map[string]any{"task": task})
}

func (s *Server) handleCreateAgentUpgrade(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	var req createAgentUpgradeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Version = strings.TrimSpace(req.Version)
	req.SHA256 = strings.ToLower(strings.TrimSpace(req.SHA256))
	targetVersion, ok := parseAgentReleaseVersion(req.Version)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_agent_version", "version must use MAJOR.MINOR.PATCH without a v prefix")
		return
	}
	digest, err := hex.DecodeString(req.SHA256)
	if err != nil || len(digest) != 32 {
		writeError(w, http.StatusBadRequest, "invalid_agent_sha256", "sha256 must be a 64-character hexadecimal SHA-256 digest")
		return
	}
	agent, err := s.store.GetAgent(agentID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "agent_not_found", "agent not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if (agent.OS != "linux" && agent.OS != "windows") || agent.Arch != "amd64" {
		writeError(w, http.StatusBadRequest, "unsupported_agent_platform", "automatic upgrades currently support Linux/AMD64 and Windows/AMD64 Agents")
		return
	}
	activeUpgrade, err := s.store.HasActiveAgentUpgrade(agentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if activeUpgrade {
		writeError(w, http.StatusConflict, "agent_upgrade_already_queued", "this Agent already has an active upgrade task")
		return
	}
	currentVersion, valid := parseAgentReleaseVersion(agent.Version)
	minimumVersion, _ := parseAgentReleaseVersion(minimumAgentUpdaterVersion)
	if !valid || compareAgentReleaseVersions(currentVersion, minimumVersion) < 0 {
		writeError(w, http.StatusConflict, "agent_updater_bootstrap_required", "install Agent 0.7.0 or later manually with the platform installer before using automatic upgrades")
		return
	}
	if compareAgentReleaseVersions(targetVersion, currentVersion) <= 0 {
		writeError(w, http.StatusConflict, "agent_version_not_newer", "target Agent version must be newer than the currently reported version")
		return
	}
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	now := time.Now().UTC()
	payload, err := json.Marshal(agentUpgradePayload{Version: req.Version, SHA256: req.SHA256})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "task_payload_error", err.Error())
		return
	}
	task := domain.AgentTask{
		ID: id, AgentID: agentID, Kind: "agent.upgrade", Payload: payload,
		Status: "queued", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}
	if err = s.createAgentTask(task); err != nil {
		if errors.Is(err, storage.ErrAgentUpgradeAlreadyQueued) {
			writeError(w, http.StatusConflict, "agent_upgrade_already_queued", "this Agent already has an active upgrade task")
			return
		}
		writeError(w, http.StatusInternalServerError, "task_create_failed", err.Error())
		return
	}
	s.recordAudit(r, "agent.upgrade.queue", agentID+"/"+req.Version, "queued")
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func parseAgentReleaseVersion(value string) ([3]uint64, bool) {
	var version [3]uint64
	parts := strings.Split(value, ".")
	if len(parts) != len(version) {
		return version, false
	}
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return version, false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return version, false
			}
		}
		number, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return version, false
		}
		version[i] = number
	}
	return version, true
}

func compareAgentReleaseVersions(a, b [3]uint64) int {
	for i := range a {
		if a[i] > b[i] {
			return 1
		}
		if a[i] < b[i] {
			return -1
		}
	}
	return 0
}

func (s *Server) handleListDeployments(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 200 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 200")
			return
		}
		limit = parsed
	}
	items, err := s.store.ListDeploymentTasks(limit)
	if err != nil {
		s.recordAudit(r, "deployment.history.read", "deployments", "failed")
		writeError(w, http.StatusInternalServerError, "deployment_history_read_failed", err.Error())
		return
	}
	summary := map[string]int{"total": len(items), "queued": 0, "leased": 0, "succeeded": 0, "failed": 0}
	for _, item := range items { summary[item.Status]++ }
	identity, _ := requestAccessIdentity(r)
	if identity.Scoped {
		filtered := make([]domain.AgentTask, 0, len(items))
		for _, item := range items { if s.taskInAccessScope(r, item) { filtered = append(filtered, item) } }
		items = filtered
		summary = map[string]int{"total": len(items), "queued": 0, "leased": 0, "succeeded": 0, "failed": 0}
		for _, item := range items { summary[item.Status]++ }
	}
	s.recordAudit(r, "deployment.history.read", "deployments", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "summary": summary})
}

func (s *Server) handleRetryDeployment(w http.ResponseWriter, r *http.Request) {
	original, err := s.store.GetAgentTaskByID(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "deployment_not_found", "deployment task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "deployment_read_failed", err.Error())
		return
	}
	if original.Status != "failed" {
		writeError(w, http.StatusConflict, "deployment_not_failed", "only failed deployment tasks can be retried")
		return
	}
	var retryScope struct {
		CertificateID string `json:"certificateId"`
	}
	if err := json.Unmarshal(original.Payload, &retryScope); err != nil || !s.requireDeploymentScope(w, r, original.AgentID, retryScope.CertificateID) {
		if err != nil {
			writeError(w, http.StatusBadRequest, "deployment_payload_invalid", "stored deployment payload is invalid")
		}
		return
	}
	switch original.Kind {
	case "nginx.deploy":
		var payload nginxDeploymentRequest
		if err = json.Unmarshal(original.Payload, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "deployment_payload_invalid", "stored Nginx deployment payload is invalid")
			return
		}
		if _, err = s.validateNginxDeployment(original.AgentID, payload); err != nil {
			writeError(w, http.StatusBadRequest, "deployment_target_invalid", err.Error())
			return
		}
	case "iis.deploy":
		var payload iisDeploymentRequest
		if err = json.Unmarshal(original.Payload, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "deployment_payload_invalid", "stored IIS deployment payload is invalid")
			return
		}
		if _, err = s.validateIISDeployment(original.AgentID, payload); err != nil {
			writeError(w, http.StatusBadRequest, "deployment_target_invalid", err.Error())
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "unsupported_deployment_kind", "only Nginx and IIS deployment tasks can be retried")
		return
	}
	if s.submitApproval(w, r, "deployment.retry", original.ID, original.ID, "Retry failed deployment "+original.ID, map[string]any{}) { return }
	retryID, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	now := time.Now().UTC()
	retryCandidate := domain.AgentTask{
		ID: retryID, AgentID: original.AgentID, Kind: original.Kind, Payload: original.Payload,
		CreatedAt: now, UpdatedAt: now,
	}
	signature, err := security.SignAgentTask(
		s.taskSigningKey, retryCandidate.ID, retryCandidate.AgentID, retryCandidate.Kind,
		retryCandidate.Payload, retryCandidate.CreatedAt,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "deployment_retry_signing_failed", err.Error())
		return
	}
	retry, err := s.store.CreateSignedAgentTaskRetry(original.ID, retryID, signature, now)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrAgentTaskAlreadyRetried):
			writeError(w, http.StatusConflict, "deployment_already_retried", "this deployment task already has a retry; retry the latest failed task instead")
		case errors.Is(err, storage.ErrAgentTaskNotRetryable):
			writeError(w, http.StatusConflict, "deployment_not_retryable", "only failed Nginx/IIS deployment tasks can be retried")
		case errors.Is(err, sql.ErrNoRows):
			writeError(w, http.StatusNotFound, "deployment_not_found", "deployment task no longer exists")
		default:
			writeError(w, http.StatusInternalServerError, "deployment_retry_failed", err.Error())
		}
		return
	}
	s.recordAudit(r, "deployment.retry", original.ID, "queued")
	writeJSON(w, http.StatusAccepted, map[string]any{"task": retry})
}

func (s *Server) handleListAgentTasks(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 200 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 200")
			return
		}
		limit = parsed
	}
	items, err := s.store.ListAgentTasks(limit)
	if err != nil {
		s.recordAudit(r, "agent.task.history.read", "agent-tasks", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	identity, _ := requestAccessIdentity(r)
	if identity.Scoped {
		filtered := make([]domain.AgentTask, 0, len(items))
		for _, item := range items { if s.taskInAccessScope(r, item) { filtered = append(filtered, item) } }
		items = filtered
	}
	s.recordAudit(r, "agent.task.history.read", "agent-tasks", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handlePollTasks(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(security.AgentTaskSigningProtocolHeader) != security.AgentTaskSigningProtocolVersion {
		writeError(w, http.StatusUpgradeRequired, "agent_upgrade_required", "upgrade the Agent to a version that verifies signed task payloads")
		return
	}
	agentID := r.Header.Get("X-SSLGuard-Agent-ID")
	items, err := s.store.ClaimAgentTasks(agentID, time.Now().UTC(), 5*time.Minute, 5)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "task_poll_failed", err.Error())
		return
	}
	tasks := make([]agentTaskDelivery, 0, len(items))
	for _, item := range items {
		if !s.verifyAgentTaskSignature(item) {
			now := time.Now().UTC()
			completed, completeErr := s.store.CompleteAgentTask(
				agentID, item.ID, item.LeaseToken, "failed", json.RawMessage(`{}`),
				"stored Agent task signature is invalid", now,
			)
			if completeErr != nil {
				writeError(w, http.StatusInternalServerError, "task_signature_rejection_failed", completeErr.Error())
				return
			}
			if !completed {
				writeError(w, http.StatusConflict, "task_signature_rejection_conflict", "invalid task lease while rejecting the signed task")
				return
			}
			s.recordAuditAs("agent:"+agentID, "agent.task.signature.verify", item.ID, "failed")
			continue
		}
		s.recordAuditAs("agent:"+agentID, "agent.task.deliver", item.ID, "leased")
		tasks = append(tasks, agentTaskDelivery{
			ID: item.ID, AgentID: item.AgentID, Kind: item.Kind, Payload: item.Payload,
			CreatedAt: item.CreatedAt, Signature: item.Signature, Attempts: item.Attempts,
			LeaseToken: item.LeaseToken, LeaseExpiresAt: item.LeaseExpiresAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tasks": tasks, "serverTime": time.Now().UTC(),
		"taskSigningPublicKey": s.taskSigningPublicKeyEncoded,
	})
}

func (s *Server) handleCompleteAgentTask(w http.ResponseWriter, r *http.Request) {
	var req completeAgentTaskRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if len(req.Result) > 64*1024 || len(req.Error) > 2048 {
		writeError(w, http.StatusRequestEntityTooLarge, "task_result_too_large", "task result or error exceeds the allowed size")
		return
	}
	if req.LeaseToken == "" || (req.Status != "succeeded" && req.Status != "failed") {
		writeError(w, http.StatusBadRequest, "invalid_task_completion", "leaseToken and a succeeded/failed status are required")
		return
	}
	agentID := r.Header.Get("X-SSLGuard-Agent-ID")
	taskID := r.PathValue("id")
	completedTask, _ := s.store.GetAgentTask(agentID, taskID)
	if completedTask.ID != "" && completedTask.Status == req.Status && completedTask.CompletedAt != nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "accepted", "idempotent": true})
		return
	}
	updated, err := s.store.CompleteAgentTask(agentID, taskID, req.LeaseToken, req.Status, req.Result, req.Error, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusBadRequest, "task_completion_invalid", err.Error())
		return
	}
	if !updated {
		s.recordAuditAs("agent:"+agentID, "agent.task.complete", taskID, "lease_denied")
		writeError(w, http.StatusConflict, "task_lease_invalid", "task lease is expired, invalid, or belongs to another agent")
		return
	}
	now := time.Now().UTC()
	s.recordAuditAs("agent:"+agentID, "agent.task.complete", taskID, req.Status)
	if completedTask.Kind == "agent.upgrade" {
		s.recordAuditAs("agent:"+agentID, "agent.upgrade.complete", taskID, req.Status)
	}
	if req.Status == "failed" {
		s.notifyDeploymentTaskFailure(completedTask, req.Error, now)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "accepted"})
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	if s.submitApproval(w, r, "agent.enrollment_token.create", "", "Agent enrollment", "Create a one-time Agent enrollment token", map[string]any{}) { return }
	token, err := security.RandomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_error", err.Error())
		return
	}
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	expires := time.Now().UTC().Add(15 * time.Minute)
	if err = s.store.AddEnrollmentToken(id, security.TokenHash(token), expires); err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAudit(r, "agent.enrollment_token.create", id, "success")
	writeJSON(w, http.StatusCreated, createEnrollmentTokenResponse{Token: token, ExpiresAt: expires})
}
