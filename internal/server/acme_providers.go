package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
)

type customACMEProviderRequest struct {
	Name string `json:"name"`
	DirectoryURL string `json:"directoryUrl"`
}

func (s *Server) handleListCustomACMEProviders(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListCustomACMEProviders()
	if err != nil {
		s.recordAudit(r, "acme.provider.list", "custom-acme-providers", "failed")
		writeError(w, http.StatusInternalServerError, "provider_read_failed", err.Error())
		return
	}
	s.recordAudit(r, "acme.provider.list", "custom-acme-providers", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleTestCustomACMEProvider(w http.ResponseWriter, r *http.Request) {
	var req customACMEProviderRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	info, err := acme.CheckDirectory(ctx, req.DirectoryURL)
	if err != nil {
		s.recordAudit(r, "acme.provider.test", "custom-acme-directory", "failed")
		writeError(w, http.StatusBadRequest, "acme_directory_test_failed", err.Error())
		return
	}
	s.recordAudit(r, "acme.provider.test", info.DirectoryURL, "success")
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleCreateCustomACMEProvider(w http.ResponseWriter, r *http.Request) {
	var req customACMEProviderRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	name, err := validateCustomProviderName(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_provider_name", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	info, err := acme.CheckDirectory(ctx, req.DirectoryURL)
	if err != nil {
		s.recordAudit(r, "acme.provider.create", name, "directory_test_failed")
		writeError(w, http.StatusBadRequest, "acme_directory_test_failed", err.Error())
		return
	}
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "provider_id_failed", err.Error())
		return
	}
	now := time.Now().UTC()
	item := domain.CustomACMEProvider{ID: id, Name: name, DirectoryURL: info.DirectoryURL, EABRequired: info.ExternalAccountRequired, CreatedAt: now, UpdatedAt: now}
	if err = s.store.SaveCustomACMEProvider(item); err != nil {
		s.recordAudit(r, "acme.provider.create", id, "failed")
		writeError(w, http.StatusConflict, "provider_save_failed", "provider could not be saved; check whether this directory URL already exists")
		return
	}
	s.recordAudit(r, "acme.provider.create", id, "success")
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) handleUpdateCustomACMEProvider(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	items, err := s.store.ListCustomACMEProviders()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "provider_read_failed", err.Error())
		return
	}
	var existing *domain.CustomACMEProvider
	for i := range items {
		if items[i].ID == id {
			existing = &items[i]
			break
		}
	}
	if existing == nil {
		writeError(w, http.StatusNotFound, "provider_not_found", "custom ACME provider not found")
		return
	}
	var req customACMEProviderRequest
	if err = decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	name, err := validateCustomProviderName(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_provider_name", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	info, err := acme.CheckDirectory(ctx, req.DirectoryURL)
	if err != nil {
		s.recordAudit(r, "acme.provider.update", id, "directory_test_failed")
		writeError(w, http.StatusBadRequest, "acme_directory_test_failed", err.Error())
		return
	}
	existing.Name = name
	existing.DirectoryURL = info.DirectoryURL
	existing.EABRequired = info.ExternalAccountRequired
	existing.UpdatedAt = time.Now().UTC()
	if err = s.store.SaveCustomACMEProvider(*existing); err != nil {
		s.recordAudit(r, "acme.provider.update", id, "failed")
		writeError(w, http.StatusConflict, "provider_save_failed", "provider could not be updated; check whether this directory URL already exists")
		return
	}
	s.recordAudit(r, "acme.provider.update", id, "success")
	writeJSON(w, http.StatusOK, *existing)
}

func (s *Server) handleDeleteCustomACMEProvider(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	deleted, err := s.store.DeleteCustomACMEProvider(id)
	if err != nil {
		s.recordAudit(r, "acme.provider.delete", id, "failed")
		writeError(w, http.StatusInternalServerError, "provider_delete_failed", err.Error())
		return
	}
	if !deleted {
		writeError(w, http.StatusNotFound, "provider_not_found", "custom ACME provider not found")
		return
	}
	s.recordAudit(r, "acme.provider.delete", id, "success")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func validateCustomProviderName(value string) (string, error) {
	name := strings.TrimSpace(value)
	if name == "" || len(name) > 80 {
		return "", errors.New("provider name must contain between 1 and 80 characters")
	}
	return name, nil
}

type dnsProviderPermissionTestRequest struct {
	Provider       string            `json:"provider"`
	Domain         string            `json:"domain"`
	DNSCredentials map[string]string `json:"dnsCredentials"`
}

func (s *Server) handleTestDNSProviderPermissions(w http.ResponseWriter, r *http.Request) {
	var req dnsProviderPermissionTestRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	domainName := strings.TrimSpace(req.Domain)
	if len(domainName) > 253 {
		writeError(w, http.StatusBadRequest, "invalid_dns_test_domain", "DNS test domain must be 253 characters or fewer")
		return
	}
	resource := provider + ":" + domainName
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	result, err := acme.TestDNSProvider(ctx, provider, domainName, req.DNSCredentials)
	if err != nil {
		message := redactSecrets(err.Error(), dnsCredentialValues(req.DNSCredentials)...)
		if result.CleanupPending {
			s.recordAudit(r, "acme.dns_provider.test", resource, "cleanup_failed")
			recordName := result.TXTRecordName
			if recordName == "" {
				recordName = "_acme-challenge." + result.Domain
			}
			writeError(w, http.StatusBadGateway, "dns_txt_cleanup_failed", message+"; remove the temporary TXT record "+recordName+" manually if it remains")
			return
		}
		s.recordAudit(r, "acme.dns_provider.test", resource, "failed")
		writeError(w, http.StatusBadRequest, "dns_provider_test_failed", message)
		return
	}
	s.recordAudit(r, "acme.dns_provider.test", resource, "success")
	writeJSON(w, http.StatusOK, result)
}
