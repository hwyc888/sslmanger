package server

import (
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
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

func (s *Server) handlePollTasks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tasks": []any{}, "serverTime": time.Now().UTC()})
}

type createEnrollmentTokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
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
	writeJSON(w, http.StatusCreated, createEnrollmentTokenResponse{Token: token, ExpiresAt: expires})
}
