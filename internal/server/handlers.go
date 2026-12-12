package server

import (
	"database/sql"
	"encoding/json"
	"errors"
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
}

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListDomains()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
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
	id, err := security.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "id_error", err.Error())
		return
	}
	d := domain.Domain{ID: id, Hostname: host, Port: req.Port, SNI: sni, Status: "pending", CreatedAt: time.Now().UTC()}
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

func (s *Server) handleProbeDomain(w http.ResponseWriter, r *http.Request) {
	d, err := s.store.GetDomain(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "domain not found")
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
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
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
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListAgents()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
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
