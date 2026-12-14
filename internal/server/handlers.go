package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
)

type createDomainRequest struct {
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
	SNI      string `json:"sni"`
	GroupID  string `json:"groupId"`
}

type domainGroupRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func normalizeDomainGroupRequest(req domainGroupRequest) (string, string, error) {
	name := strings.TrimSpace(req.Name)
	description := strings.TrimSpace(req.Description)
	if name == "" || len(name) > 64 {
		return "", "", fmt.Errorf("分组名称不能为空且不能超过 64 个字符")
	}
	if len(description) > 256 {
		return "", "", fmt.Errorf("分组描述不能超过 256 个字符")
	}
	return name, description, nil
}

func (s *Server) validateDomainGroupID(w http.ResponseWriter, groupID string) bool {
	if groupID == "" {
		return true
	}
	if _, err := s.store.GetDomainGroup(groupID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusBadRequest, "invalid_group", "domain group not found")
		} else {
			writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		}
		return false
	}
	return true
}

func (s *Server) handleListDomainGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.store.ListDomainGroups()
	if err != nil {
		s.recordAudit(r, "domain_group.list", "domain-groups", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	domains, err := s.store.ListDomains()
	if err != nil {
		s.recordAudit(r, "domain_group.list", "domain-groups", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	domains, err = s.filterDomainsByAccessScope(r, domains)
	if err != nil {
		s.recordAudit(r, "domain_group.list", "domain-groups", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	counts := make(map[string]int, len(groups))
	for _, item := range domains {
		if item.GroupID != "" {
			counts[item.GroupID]++
		}
	}
	identity, _ := requestAccessIdentity(r)
	scoped := identity.Role != "admin" && identity.Scoped
	visible := make([]domain.DomainGroup, 0, len(groups))
	for _, item := range groups {
		item.DomainCount = counts[item.ID]
		if scoped && item.DomainCount == 0 {
			continue
		}
		visible = append(visible, item)
	}
	s.recordAudit(r, "domain_group.list", "domain-groups", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": visible})
}

func (s *Server) handleCreateDomainGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireGlobalResourceScope(w, r) {
		return
	}
	var req domainGroupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	name, description, err := normalizeDomainGroupRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_group", err.Error())
		return
	}
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	now := time.Now().UTC()
	item := domain.DomainGroup{ID: id, Name: name, Description: description, CreatedAt: now, UpdatedAt: now}
	if err = s.store.CreateDomainGroup(item); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "group_exists", "domain group name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAudit(r, "domain_group.create", item.ID, "created")
	writeJSON(w, http.StatusCreated, map[string]any{"group": item})
}

func (s *Server) handleUpdateDomainGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireGlobalResourceScope(w, r) {
		return
	}
	id := r.PathValue("id")
	item, err := s.store.GetDomainGroup(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "domain group not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	var req domainGroupRequest
	if err = decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	name, description, err := normalizeDomainGroupRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_group", err.Error())
		return
	}
	item.Name, item.Description, item.UpdatedAt = name, description, time.Now().UTC()
	if err = s.store.UpdateDomainGroup(item); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "group_exists", "domain group name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAudit(r, "domain_group.update", id, "updated")
	writeJSON(w, http.StatusOK, map[string]any{"group": item})
}

func (s *Server) handleDeleteDomainGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireGlobalResourceScope(w, r) {
		return
	}
	id := r.PathValue("id")
	if err := s.store.DeleteDomainGroup(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "domain group not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAudit(r, "domain_group.delete", id, "deleted_domains_ungrouped")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "domains": "ungrouped"})
}

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListDomains()
	if err != nil {
		s.recordAudit(r, "domain.inventory.read", "domains", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	items, err = s.filterDomainsByAccessScope(r, items)
	if err != nil {
		s.recordAudit(r, "domain.inventory.read", "domains", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAudit(r, "domain.inventory.read", "domains", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	if !s.requireGlobalResourceScope(w, r) { return }
	var req createDomainRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	host, err := domain.NormalizeHostname(req.Hostname)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_hostname", err.Error())
		return
	}
	if req.Port == 0 {
		req.Port = 443
	}
	if err = domain.ValidatePort(req.Port); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_port", err.Error())
		return
	}
	sni := strings.TrimSpace(req.SNI)
	if sni == "" {
		sni = host
	} else {
		sni, err = domain.NormalizeHostname(sni)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_sni", err.Error())
			return
		}
	}
	if !s.validateDomainGroupID(w, req.GroupID) {
		return
	}
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	d := domain.Domain{ID: id, Hostname: host, Port: req.Port, SNI: sni, GroupID: req.GroupID, Status: "pending", CreatedAt: time.Now().UTC()}
	if err = s.store.CreateDomain(d); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "domain_exists", "domain and port already exist")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	job, err := s.newProbeJob(d, s.auditActor(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	s.recordAudit(r, "domain.create", d.ID, "accepted")
	writeJSON(w, http.StatusAccepted, map[string]any{"domain": d, "jobId": job.ID})
}

type updateDomainRequest struct {
	Hostname string  `json:"hostname"`
	Port     int     `json:"port"`
	SNI      *string `json:"sni"`
	GroupID  *string `json:"groupId"`
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := s.store.GetDomain(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if !s.requireDomainScope(w, r, d) {
		return
	}

	var req updateDomainRequest
	if err = decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	host, err := domain.NormalizeHostname(req.Hostname)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_hostname", err.Error())
		return
	}
	port := req.Port
	if port == 0 {
		port = d.Port
	}
	if err = domain.ValidatePort(port); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_port", err.Error())
		return
	}
	sni := host
	if req.SNI == nil {
		if d.SNI != d.Hostname {
			sni = d.SNI
		}
	} else if value := strings.TrimSpace(*req.SNI); value != "" {
		sni, err = domain.NormalizeHostname(value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_sni", err.Error())
			return
		}
	}

	if req.GroupID != nil {
		groupID := strings.TrimSpace(*req.GroupID)
		if groupID != d.GroupID && !s.requireGlobalResourceScope(w, r) {
			return
		}
		if !s.validateDomainGroupID(w, groupID) {
			return
		}
		d.GroupID = groupID
	}
	d.Hostname, d.Port, d.SNI = host, port, sni
	d.Status, d.LastProbeAt, d.LastError = "pending", nil, ""
	if err = s.store.UpdateDomain(d); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "domain_exists", "domain and port already exist")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	job, err := s.newProbeJob(d, s.auditActor(r))
	if err != nil {
		s.recordAudit(r, "domain.update", d.ID, "probe_enqueue_failed")
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	s.recordAudit(r, "domain.update", d.ID, "accepted")
	writeJSON(w, http.StatusAccepted, map[string]any{"domain": d, "jobId": job.ID})
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := s.store.GetDomain(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if !s.requireDomainScope(w, r, d) {
		return
	}
	if err = s.store.DeleteDomain(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	s.recordAudit(r, "domain.delete", id, "deleted")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}


const maxDomainBatchSize = 100

type batchDomainIDsRequest struct {
	IDs []string `json:"ids"`
}

type batchUpdateDomainItem struct {
	ID       string  `json:"id"`
	Hostname string  `json:"hostname"`
	Port     int     `json:"port"`
	SNI      string  `json:"sni"`
	GroupID  *string `json:"groupId"`
}

type batchUpdateDomainsRequest struct {
	Domains []batchUpdateDomainItem `json:"domains"`
}

func normalizeBatchDomainIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("select at least one domain")
	}
	if len(ids) > maxDomainBatchSize {
		return nil, fmt.Errorf("a batch can contain at most %d domains", maxDomainBatchSize)
	}
	seen := make(map[string]struct{}, len(ids))
	for i := range ids {
		ids[i] = strings.TrimSpace(ids[i])
		if ids[i] == "" {
			return nil, fmt.Errorf("domain IDs cannot be empty")
		}
		if _, exists := seen[ids[i]]; exists {
			return nil, fmt.Errorf("duplicate domain ID")
		}
		seen[ids[i]] = struct{}{}
	}
	return ids, nil
}

func (s *Server) loadAuthorizedDomains(w http.ResponseWriter, r *http.Request, ids []string) ([]domain.Domain, bool) {
	items := make([]domain.Domain, 0, len(ids))
	for _, id := range ids {
		item, err := s.store.GetDomain(id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeError(w, http.StatusNotFound, "not_found", "one or more domains were not found")
			} else {
				writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
			}
			return nil, false
		}
		if !s.requireDomainScope(w, r, item) {
			return nil, false
		}
		items = append(items, item)
	}
	return items, true
}

func (s *Server) makeProbeJobs(items []domain.Domain) ([]domain.Job, error) {
	jobs := make([]domain.Job, 0, len(items))
	for _, item := range items {
		id, err := security.NewID()
		if err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		jobs = append(jobs, domain.Job{
			ID: id, DomainID: item.ID, Kind: "certificate_probe",
			Status: "queued", CreatedAt: now, UpdatedAt: now,
		})
	}
	return jobs, nil
}

func (s *Server) startProbeJobs(items []domain.Domain, jobs []domain.Job, actor string) {
	for i, item := range items {
		go s.runProbe(jobs[i].ID, item.ID, item.Hostname, item.Port, item.SNI, actor)
	}
}

func (s *Server) handleBatchProbeDomains(w http.ResponseWriter, r *http.Request) {
	var req batchDomainIDsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	ids, err := normalizeBatchDomainIDs(req.IDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_batch", err.Error())
		return
	}
	items, ok := s.loadAuthorizedDomains(w, r, ids)
	if !ok {
		return
	}
	jobs, err := s.makeProbeJobs(items)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	if err = s.store.CreateJobs(jobs); err != nil {
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	actor := s.auditActor(r)
	s.startProbeJobs(items, jobs, actor)
	jobIDs := make([]string, 0, len(jobs))
	for i, item := range items {
		jobIDs = append(jobIDs, jobs[i].ID)
		s.recordAudit(r, "domain.probe.batch", item.ID, "accepted")
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"jobIds": jobIDs, "count": len(jobIDs)})
}

func (s *Server) handleBatchUpdateDomains(w http.ResponseWriter, r *http.Request) {
	var req batchUpdateDomainsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if len(req.Domains) == 0 || len(req.Domains) > maxDomainBatchSize {
		writeError(w, http.StatusBadRequest, "invalid_batch", fmt.Sprintf("select between 1 and %d domains", maxDomainBatchSize))
		return
	}
	ids := make([]string, 0, len(req.Domains))
	for _, item := range req.Domains {
		ids = append(ids, item.ID)
	}
	ids, err := normalizeBatchDomainIDs(ids)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_batch", err.Error())
		return
	}
	for i := range req.Domains {
		req.Domains[i].ID = ids[i]
	}
	current, ok := s.loadAuthorizedDomains(w, r, ids)
	if !ok {
		return
	}
	currentByID := make(map[string]domain.Domain, len(current))
	for _, item := range current {
		currentByID[item.ID] = item
	}
	updates := make([]domain.Domain, 0, len(req.Domains))
	for _, input := range req.Domains {
		item := currentByID[input.ID]
		host, err := domain.NormalizeHostname(input.Hostname)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_hostname", err.Error())
			return
		}
		port := input.Port
		if port == 0 {
			port = item.Port
		}
		if err = domain.ValidatePort(port); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_port", err.Error())
			return
		}
		sni := host
		if value := strings.TrimSpace(input.SNI); value != "" {
			sni, err = domain.NormalizeHostname(value)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_sni", err.Error())
				return
			}
		}
		if input.GroupID != nil {
			groupID := strings.TrimSpace(*input.GroupID)
			if groupID != item.GroupID {
				if !s.requireGlobalResourceScope(w, r) {
					return
				}
			}
			if !s.validateDomainGroupID(w, groupID) {
				return
			}
			item.GroupID = groupID
		}
		item.Hostname, item.Port, item.SNI = host, port, sni
		item.Status, item.LastProbeAt, item.LastError = "pending", nil, ""
		updates = append(updates, item)
	}
	jobs, err := s.makeProbeJobs(updates)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	if err = s.store.UpdateDomainsAndCreateJobs(updates, jobs); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "domain_exists", "one or more domain and port combinations already exist")
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "one or more domains were not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	actor := s.auditActor(r)
	s.startProbeJobs(updates, jobs, actor)
	jobIDs := make([]string, 0, len(jobs))
	for i, item := range updates {
		jobIDs = append(jobIDs, jobs[i].ID)
		s.recordAudit(r, "domain.update.batch", item.ID, "accepted")
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"items": updates, "jobIds": jobIDs, "count": len(updates)})
}

func (s *Server) handleBatchDeleteDomains(w http.ResponseWriter, r *http.Request) {
	var req batchDomainIDsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	ids, err := normalizeBatchDomainIDs(req.IDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_batch", err.Error())
		return
	}
	items, ok := s.loadAuthorizedDomains(w, r, ids)
	if !ok {
		return
	}
	if err = s.store.DeleteDomains(ids); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "one or more domains were not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	for _, item := range items {
		s.recordAudit(r, "domain.delete.batch", item.ID, "deleted")
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "count": len(items)})
}

func (s *Server) handleProbeDomain(w http.ResponseWriter, r *http.Request) {
	if !s.requireDomainIDScope(w, r, r.PathValue("id")) { return }
	d, err := s.store.GetDomain(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if !s.requireDomainScope(w, r, d) { return }
	job, err := s.newProbeJob(d, s.auditActor(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	s.recordAudit(r, "domain.probe", d.ID, "accepted")
	writeJSON(w, http.StatusAccepted, map[string]any{"jobId": job.ID, "status": job.Status})
}

func (s *Server) newProbeJob(d domain.Domain, actor string) (domain.Job, error) {
	id, err := security.NewID()
	if err != nil {
		return domain.Job{}, err
	}
	now := time.Now().UTC()
	j := domain.Job{ID: id, DomainID: d.ID, Kind: "certificate_probe", Status: "queued", CreatedAt: now, UpdatedAt: now}
	if err = s.store.CreateJob(j); err != nil {
		return j, err
	}
	go s.runProbe(j.ID, d.ID, d.Hostname, d.Port, d.SNI, actor)
	return j, nil
}

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListCertificates()
	if err != nil {
		s.recordAudit(r, "certificate.discovery.inventory.read", "discovered-certificates", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	domains, err := s.store.ListDomains()
	if err != nil {
		s.recordAudit(r, "certificate.discovery.inventory.read", "discovered-certificates", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	domains, err = s.filterDomainsByAccessScope(r, domains)
	if err != nil {
		s.recordAudit(r, "certificate.discovery.inventory.read", "discovered-certificates", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	allowed := make(map[string]bool, len(domains))
	for _, item := range domains { allowed[item.ID] = true }
	filtered := make([]domain.Certificate, 0, len(items))
	for _, item := range items { if allowed[item.DomainID] { filtered = append(filtered, item) } }
	s.recordAudit(r, "certificate.discovery.inventory.read", "discovered-certificates", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": filtered})
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	item, err := s.store.GetJob(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "job not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	domains, err := s.store.ListDomains()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	allowedDomains, err := s.filterDomainsByAccessScope(r, domains)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	allowed := false
	for _, domain := range allowedDomains { if domain.ID == item.DomainID { allowed = true; break } }
	if !allowed {
		s.recordAudit(r, "access.denied", r.URL.Path, "domain_scope_denied")
		writeError(w, http.StatusForbidden, "domain_scope_denied", "access token is not scoped for this domain")
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListAgents()
	if err != nil {
		s.recordAudit(r, "agent.inventory.read", "agents", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	identity, _ := requestAccessIdentity(r)
	if identity.Scoped && len(identity.AgentIDs) > 0 {
		filtered := make([]domain.Agent, 0, len(items))
		for _, item := range items { if agentScopeAllows(identity, item.ID) { filtered = append(filtered, item) } }
		items = filtered
	}
	s.recordAudit(r, "agent.inventory.read", "agents", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024*1024)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request must contain one JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}
