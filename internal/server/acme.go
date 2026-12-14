package server

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	acmesvc "github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
)

func (s *Server) handleIssueACME(w http.ResponseWriter, r *http.Request) {
	if !s.requireGlobalResourceScope(w, r) { return }
	if s.acmeService == nil {
		writeError(w, http.StatusServiceUnavailable, "acme_unavailable", "ACME service is not initialized")
		return
	}
	var req acmesvc.IssueRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	providerName := req.CA
	if req.CAName != "" {
		providerName = req.CAName
	}
	if s.submitApproval(w, r, "acme.issue", "", "ACME issuance", "Request ACME issuance for "+strings.Join(req.Domains, ", ")+ " via "+providerName, req) { return }
	job, err := s.newAsyncJob("acme_issue")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	go s.runACMEIssueJob(job.ID, req, s.auditActor(r))
	s.recordAudit(r, "acme.issue", job.ID, "queued")
	writeJSON(w, http.StatusAccepted, map[string]any{"jobId": job.ID, "status": job.Status})
}

func (s *Server) handleListManagedCertificates(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListManagedCertificates()
	if err != nil {
		s.recordAudit(r, "certificate.inventory.read", "managed-certificates", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	items = s.filterManagedCertificates(r, items)
	s.recordAudit(r, "certificate.inventory.read", "managed-certificates", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleGetManagedCertificate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.requireCertificateScope(w, r, id) { return }
	item, err := s.store.GetManagedCertificate(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.recordAudit(r, "certificate.read", id, "not_found")
			writeError(w, http.StatusNotFound, "not_found", "managed certificate not found")
			return
		}
		s.recordAudit(r, "certificate.read", id, "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAudit(r, "certificate.read", id, "success")
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleListManagedCertificateVersions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.requireCertificateScope(w, r, id) { return }
	if _, err := s.store.GetManagedCertificate(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.recordAudit(r, "certificate.versions.read", id, "not_found")
			writeError(w, http.StatusNotFound, "not_found", "managed certificate not found")
			return
		}
		s.recordAudit(r, "certificate.versions.read", id, "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	items, err := s.store.ListManagedCertificateVersions(id)
	if err != nil {
		s.recordAudit(r, "certificate.versions.read", id, "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAudit(r, "certificate.versions.read", id, "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleRenewManagedCertificate(w http.ResponseWriter, r *http.Request) {
	if !s.requireCertificateScope(w, r, r.PathValue("id")) { return }
	if s.acmeService == nil {
		writeError(w, http.StatusServiceUnavailable, "acme_unavailable", "ACME service is not initialized")
		return
	}
	id := r.PathValue("id")
	if _, err := s.store.GetManagedCertificate(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "managed certificate not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if s.submitApproval(w, r, "certificate.renew", id, id, "Renew managed certificate "+id, map[string]any{}) { return }
	job, err := s.newAsyncJob("acme_renew")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	go s.runACMERenewJob(job.ID, id, s.auditActor(r))
	s.recordAudit(r, "certificate.renew", id, "queued")
	writeJSON(w, http.StatusAccepted, map[string]any{"jobId": job.ID, "status": job.Status})
}

func (s *Server) handleImportManagedCertificate(w http.ResponseWriter, r *http.Request) {
	if !s.requireGlobalResourceScope(w, r) { return }
	if s.acmeService == nil {
		writeError(w, http.StatusServiceUnavailable, "certificate_service_unavailable", "certificate service is not initialized")
		return
	}
	var req acmesvc.ImportRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if s.submitApproval(w, r, "certificate.import", "", "certificate import", "Import certificate for "+strings.Join(req.Domains, ", "), req) { return }
	item, err := s.acmeService.Import(r.Context(), req)
	if err != nil {
		s.recordAudit(r, "certificate.import", "certificate-import", "failed")
		writeError(w, http.StatusBadRequest, "certificate_import_failed", err.Error())
		return
	}
	s.recordAudit(r, "certificate.import", item.ID, "success")
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) handleDownloadManagedCertificate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.acmeService == nil {
		s.recordAudit(r, "certificate.private_key.export", id, "service_unavailable")
		writeError(w, http.StatusServiceUnavailable, "certificate_service_unavailable", "certificate service is not initialized")
		return
	}
	bundle, err := s.acmeService.GetBundle(id)
	if err != nil {
		s.recordAudit(r, "certificate.private_key.export", id, "failed")
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "managed certificate not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "certificate_download_failed", err.Error())
		return
	}
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	for name, content := range map[string][]byte{"fullchain.pem": bundle.CertificatePEM, "privkey.pem": bundle.PrivateKeyPEM} {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(0600)
		file, createErr := archive.CreateHeader(header)
		if createErr != nil {
			writeError(w, http.StatusInternalServerError, "archive_error", createErr.Error())
			return
		}
		if _, writeErr := file.Write(content); writeErr != nil {
			writeError(w, http.StatusInternalServerError, "archive_error", writeErr.Error())
			return
		}
	}
	if err = archive.Close(); err != nil {
		writeError(w, http.StatusInternalServerError, "archive_error", err.Error())
		return
	}
	s.recordAudit(r, "certificate.private_key.export", id, "success")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=sslguard-%s.zip", id))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buffer.Bytes())
}

func (s *Server) newAsyncJob(kind string) (domain.Job, error) {
	id, err := security.NewID()
	if err != nil {
		return domain.Job{}, err
	}
	now := time.Now().UTC()
	job := domain.Job{ID: id, Kind: kind, Status: "queued", CreatedAt: now, UpdatedAt: now}
	if err = s.store.CreateJob(job); err != nil {
		return job, err
	}
	return job, nil
}

func (s *Server) runACMEIssueJob(jobID string, req acmesvc.IssueRequest, actor string) {
	job, err := s.store.GetJob(jobID)
	if err != nil {
		return
	}
	job.Status = "running"
	job.UpdatedAt = time.Now().UTC()
	_ = s.store.UpdateJob(job)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	cert, issueErr := s.acmeService.Issue(ctx, req)
	if issueErr != nil {
		job.Status = "failed"
		job.Error = redactSecrets(issueErr.Error(), append([]string{req.DNSAPIToken, req.EABHMAC}, dnsCredentialValues(req.DNSCredentials)...)...)
	} else {
		job.Status = "succeeded"
		job.Result = cert
	}
	job.UpdatedAt = time.Now().UTC()
	_ = s.store.UpdateJob(job)
	s.recordAuditAs(actor, "acme.issue.complete", jobID, job.Status)
}

func (s *Server) runACMERenewJob(jobID, certificateID, actor string) {
	job, err := s.store.GetJob(jobID)
	if err != nil {
		return
	}
	job.Status = "running"
	job.UpdatedAt = time.Now().UTC()
	_ = s.store.UpdateJob(job)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	cert, renewErr := s.acmeService.Renew(ctx, certificateID)
	if renewErr != nil {
		job.Status = "failed"
		job.Error = renewErr.Error()
	} else {
		job.Status = "succeeded"
		job.Result = cert
	}
	job.UpdatedAt = time.Now().UTC()
	_ = s.store.UpdateJob(job)
	s.recordAuditAs(actor, "certificate.renew.complete", certificateID, job.Status)
}

func redactSecrets(message string, secrets ...string) string {
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[REDACTED]")
		}
	}
	return message
}

func dnsCredentialValues(credentials map[string]string) []string {
	values := make([]string, 0, len(credentials))
	for _, value := range credentials {
		if value != "" {
			values = append(values, value)
		}
	}
	return values
}
