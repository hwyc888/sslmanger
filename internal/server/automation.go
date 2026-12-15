package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
)

type renewalPolicyUpdate struct {
	Enabled           bool                   `json:"enabled"`
	RenewBeforeDays   int                    `json:"renewBeforeDays"`
	AutoDeploy        bool                   `json:"autoDeploy"`
	DeploymentTargets []domain.DeploymentTarget `json:"deploymentTargets,omitempty"`
	AgentID           string                 `json:"agentId,omitempty"`
	ServerName        string                 `json:"serverName,omitempty"`
	VerifyAddress     string                 `json:"verifyAddress,omitempty"`
	VerifyPort        int                    `json:"verifyPort,omitempty"`
}

func (s *Server) handleListRenewalPolicies(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.GetRenewalPolicies()
	if err != nil {
		s.recordAudit(r, "renewal_policy.list", "renewal-policies", "failed")
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	identity, _ := requestAccessIdentity(r)
	if identity.Scoped {
		filtered := make([]domain.RenewalPolicy, 0, len(items))
		for _, item := range items {
			if !certificateScopeAllows(identity, item.CertificateID) { continue }
			if len(item.DeploymentTargets) > 0 {
				targets := make([]domain.DeploymentTarget, 0, len(item.DeploymentTargets))
				for _, target := range item.DeploymentTargets {
					if agentScopeAllows(identity, target.AgentID) { targets = append(targets, target) }
				}
				item.DeploymentTargets = targets
				item.AutoDeploy = len(targets) > 0
			} else if item.AutoDeploy && !agentScopeAllows(identity, item.AgentID) {
				item.AutoDeploy = false
				item.AgentID = ""
				item.ServerName = ""
				item.VerifyAddress = ""
				item.VerifyPort = 0
			}
			filtered = append(filtered, item)
		}
		items = filtered
	}
	s.recordAudit(r, "renewal_policy.list", "renewal-policies", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleSaveRenewalPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.requireCertificateScope(w, r, id) { return }
	cert, err := s.store.GetManagedCertificate(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "certificate_not_found", "certificate not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	var req renewalPolicyUpdate
	if err = decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.RenewBeforeDays == 0 {
		req.RenewBeforeDays = 30
	}
	if req.RenewBeforeDays < 1 || req.RenewBeforeDays > 90 {
		writeError(w, http.StatusBadRequest, "invalid_renewal_window", "renewBeforeDays must be between 1 and 90")
		return
	}
	if req.Enabled && (cert.CA == "manual" || cert.Status != "active") {
		writeError(w, http.StatusBadRequest, "automatic_renewal_unavailable", "automatic renewal requires an active ACME-managed certificate")
		return
	}
	targets := req.DeploymentTargets
	if len(targets) == 0 && req.AutoDeploy {
		targets = []domain.DeploymentTarget{{
			Kind: "nginx", AgentID: req.AgentID, ServerName: req.ServerName,
			VerifyAddress: req.VerifyAddress, VerifyPort: req.VerifyPort,
		}}
	}
	if len(targets) > 10 {
		writeError(w, http.StatusBadRequest, "too_many_deployment_targets", "at most 10 deployment targets are allowed")
		return
	}
	if len(targets) > 0 && !req.Enabled {
		writeError(w, http.StatusBadRequest, "auto_deploy_requires_renewal", "enable automatic renewal before configuring deployment targets")
		return
	}
	for _, target := range targets {
		if !s.requireAgentScope(w, r, target.AgentID) { return }
	}
	normalized, err := s.validateRenewalDeploymentTargets(id, targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_deployment_target", err.Error())
		return
	}
	policy := domain.RenewalPolicy{
		CertificateID: id, Enabled: req.Enabled, RenewBeforeDays: req.RenewBeforeDays,
		AutoDeploy: len(normalized) > 0, DeploymentTargets: normalized, VerifyPort: 443,
	}
	for _, target := range normalized {
		if target.Kind == "nginx" {
			policy.AgentID = target.AgentID
			policy.ServerName = target.ServerName
			policy.VerifyAddress = target.VerifyAddress
			policy.VerifyPort = target.VerifyPort
			break
		}
	}
	req.DeploymentTargets = normalized
	req.AutoDeploy = len(normalized) > 0
	if s.submitApproval(w, r, "renewal_policy.update", id, id, "Update automatic renewal policy for "+strings.Join(cert.Domains, ", "), req) { return }
	if err = s.store.SaveRenewalPolicy(policy); err != nil {
		writeError(w, http.StatusInternalServerError, "renewal_policy_save_failed", err.Error())
		return
	}
	policyResult := "disabled"
	if policy.Enabled {
		policyResult = "enabled"
	}
	s.recordAudit(r, "renewal_policy.update", id, policyResult)
	items, err := s.store.GetRenewalPolicies()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	for _, item := range items {
		if item.CertificateID == id {
			writeJSON(w, http.StatusOK, item)
			return
		}
	}
	writeError(w, http.StatusInternalServerError, "renewal_policy_missing", "saved renewal policy could not be read")
}

func (s *Server) validateRenewalDeploymentTargets(certificateID string, targets []domain.DeploymentTarget) ([]domain.DeploymentTarget, error) {
	normalized := make([]domain.DeploymentTarget, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		target.Kind = strings.ToLower(strings.TrimSpace(target.Kind))
		switch target.Kind {
		case "nginx":
			payload, err := s.validateNginxDeployment(target.AgentID, nginxDeploymentRequest{
				CertificateID: certificateID, ServerName: target.ServerName,
				VerifyAddress: target.VerifyAddress, VerifyPort: target.VerifyPort,
			})
			if err != nil {
				return nil, fmt.Errorf("Nginx target on Agent %s: %w", target.AgentID, err)
			}
			target.SiteName = ""
			target.HTTPSPort = 443
			target.ServerName = payload.ServerName
			target.VerifyAddress = payload.VerifyAddress
			target.VerifyPort = payload.VerifyPort
		case "iis":
			payload, err := s.validateIISDeployment(target.AgentID, iisDeploymentRequest{
				CertificateID: certificateID, SiteName: target.SiteName, ServerName: target.ServerName,
				HTTPSPort: target.HTTPSPort, VerifyAddress: target.VerifyAddress, VerifyPort: target.VerifyPort,
			})
			if err != nil {
				return nil, fmt.Errorf("IIS target %s on Agent %s: %w", target.SiteName, target.AgentID, err)
			}
			target.SiteName = payload.SiteName
			target.ServerName = payload.ServerName
			target.HTTPSPort = payload.HTTPSPort
			target.VerifyAddress = payload.VerifyAddress
			target.VerifyPort = payload.VerifyPort
		default:
			return nil, fmt.Errorf("unsupported deployment target kind %q", target.Kind)
		}
		key := strings.ToLower(strings.Join([]string{target.Kind, target.AgentID, target.SiteName, target.ServerName, fmt.Sprint(target.HTTPSPort), target.VerifyAddress, fmt.Sprint(target.VerifyPort)}, "|"))
		if _, ok := seen[key]; ok {
			return nil, errors.New("duplicate deployment targets are not allowed")
		}
		seen[key] = struct{}{}
		normalized = append(normalized, target)
	}
	return normalized, nil
}

type renewalDeploymentQueueResult struct {
	Kind     string `json:"kind"`
	AgentID  string `json:"agentId"`
	SiteName string `json:"siteName,omitempty"`
	ServerName string `json:"serverName"`
	TaskID   string `json:"taskId,omitempty"`
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
}

func (s *Server) queueRenewalDeploymentTargets(certificateID string, targets []domain.DeploymentTarget) []renewalDeploymentQueueResult {
	results := make([]renewalDeploymentQueueResult, 0, len(targets))
	for _, target := range targets {
		result := renewalDeploymentQueueResult{
			Kind: target.Kind, AgentID: target.AgentID, SiteName: target.SiteName,
			ServerName: target.ServerName, Status: "failed",
		}
		var task domain.AgentTask
		var err error
		switch target.Kind {
		case "nginx":
			task, err = s.queueNginxDeploymentTask(target.AgentID, nginxDeploymentRequest{
				CertificateID: certificateID, ServerName: target.ServerName,
				VerifyAddress: target.VerifyAddress, VerifyPort: target.VerifyPort,
			})
		case "iis":
			task, err = s.queueIISDeploymentTask(target.AgentID, iisDeploymentRequest{
				CertificateID: certificateID, SiteName: target.SiteName, ServerName: target.ServerName,
				HTTPSPort: target.HTTPSPort, VerifyAddress: target.VerifyAddress, VerifyPort: target.VerifyPort,
			})
		default:
			err = fmt.Errorf("unsupported deployment target kind %q", target.Kind)
		}
		if err != nil {
			result.Error = err.Error()
			s.recordAuditAs("automation", "deployment.auto_queue", certificateID+"/"+target.AgentID+"/"+target.Kind, "failed")
		} else {
			result.TaskID = task.ID
			result.Status = "queued"
			s.recordAuditAs("automation", "deployment.auto_queue", task.ID, "queued")
		}
		results = append(results, result)
	}
	return results
}

func deploymentQueueSummary(results []renewalDeploymentQueueResult) (queued int, failed int, taskIDs []string, failures []string) {
	for _, result := range results {
		if result.Status == "queued" {
			queued++
			taskIDs = append(taskIDs, result.TaskID)
			continue
		}
		failed++
		label := result.Kind + " on Agent " + result.AgentID
		if result.SiteName != "" { label += " / " + result.SiteName }
		failures = append(failures, label+": "+result.Error)
	}
	return
}

func (s *Server) handleGetNotificationSettings(w http.ResponseWriter, r *http.Request) {
	if s.notificationService == nil {
		s.recordAudit(r, "notification.settings.read", "notification-settings", "service_unavailable")
		writeError(w, http.StatusServiceUnavailable, "notifications_unavailable", "notification service is not initialized")
		return
	}
	settings, err := s.notificationService.GetSettings()
	if err != nil {
		s.recordAudit(r, "notification.settings.read", "notification-settings", "failed")
		writeError(w, http.StatusInternalServerError, "notification_settings_read_failed", err.Error())
		return
	}
	s.recordAudit(r, "notification.settings.read", "notification-settings", "success")
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) handleSaveNotificationSettings(w http.ResponseWriter, r *http.Request) {
	if s.notificationService == nil {
		writeError(w, http.StatusServiceUnavailable, "notifications_unavailable", "notification service is not initialized")
		return
	}
	var req notifications.Update
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if s.submitApproval(w, r, "notification.settings.update", "", "notification settings", "Update SMTP and Webhook notification settings", req) { return }
	settings, err := s.notificationService.SaveSettings(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "notification_settings_invalid", err.Error())
		return
	}
	s.recordAudit(r, "notification.settings.update", "notification-settings", "success")
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	if s.notificationService == nil {
		writeError(w, http.StatusServiceUnavailable, "notifications_unavailable", "notification service is not initialized")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.notificationService.Test(ctx); err != nil {
		s.recordAudit(r, "notification.test", "notification", "failed")
		writeError(w, http.StatusBadGateway, "notification_test_failed", err.Error())
		return
	}
	s.recordAudit(r, "notification.test", "notification", "sent")
	writeJSON(w, http.StatusOK, map[string]any{"status": "sent"})
}

func (s *Server) handleListNotificationEvents(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListNotificationEvents(50)
	if err != nil {
		s.recordAudit(r, "notification.events.read", "notification-events", "failed")
		writeError(w, http.StatusInternalServerError, "notification_events_read_failed", err.Error())
		return
	}
	identity, _ := requestAccessIdentity(r)
	if identity.Scoped && len(identity.CertificateIDs) > 0 {
		filtered := make([]domain.NotificationEvent, 0, len(items))
		for _, item := range items { if certificateScopeAllows(identity, item.CertificateID) { filtered = append(filtered, item) } }
		items = filtered
	}
	s.recordAudit(r, "notification.events.read", "notification-events", "success")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) StartAutomation(ctx context.Context) {
	if s.acmeService == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		s.runAutomationTick(ctx, time.Now().UTC())
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				s.runAutomationTick(ctx, now.UTC())
			}
		}
	}()
}

func (s *Server) runAutomationTick(ctx context.Context, now time.Time) {
	if ctx.Err() != nil {
		return
	}
	s.runDueRenewals(ctx, now)
	s.enqueueExpiryNotifications(now)
	s.deliverPendingNotifications(ctx, now)
}

func (s *Server) runDueRenewals(ctx context.Context, now time.Time) {
	candidates, err := s.store.ClaimDueRenewals(now, 25*time.Minute, 1)
	if err != nil {
		slog.Error("claim due certificate renewals", "error", err)
		return
	}
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return
		}
		s.runAutomaticRenewal(ctx, candidate, now)
	}
}

func (s *Server) runAutomaticRenewal(parent context.Context, candidate domain.RenewalCandidate, startedAt time.Time) {
	job, err := s.newAsyncJob("acme_auto_renew")
	if err != nil {
		s.recordAuditAs("automation", "certificate.auto_renew", candidate.CertificateID, "job_create_failed")
		_ = s.store.FinishRenewal(candidate.CertificateID, false, time.Now().UTC(), renewalRetryDelay(candidate.ConsecutiveFailures), err.Error())
		slog.Error("create automatic renewal job", "certificateId", candidate.CertificateID, "error", err)
		return
	}
	job.Status = "running"
	job.UpdatedAt = time.Now().UTC()
	_ = s.store.UpdateJob(job)

	ctx, cancel := context.WithTimeout(parent, 20*time.Minute)
	defer cancel()
	cert, renewErr := s.acmeService.Renew(ctx, candidate.CertificateID)
	if renewErr != nil {
		now := time.Now().UTC()
		job.Status = "failed"
		job.Error = renewErr.Error()
		job.UpdatedAt = now
		_ = s.store.UpdateJob(job)
		_ = s.store.FinishRenewal(candidate.CertificateID, false, now, renewalRetryDelay(candidate.ConsecutiveFailures), renewErr.Error())
		s.recordAuditAs("automation", "certificate.auto_renew", candidate.CertificateID, "failed")
		if current, getErr := s.store.GetManagedCertificate(candidate.CertificateID); getErr == nil {
			s.enqueueCertificateNotification(current, "renewal-failed:"+job.ID, notifications.Event{
				Type: "renewal_failed", Title: "SSLGuard 证书自动续期失败",
				Message: fmt.Sprintf("域名 %s 的自动续期失败：%s", strings.Join(current.Domains, ", "), renewErr.Error()),
				CertificateID: current.ID, Domains: current.Domains,
				FingerprintSHA256: current.FingerprintSHA256, NotAfter: current.NotAfter, OccurredAt: now,
			}, now)
		}
		slog.Error("automatic certificate renewal failed", "certificateId", candidate.CertificateID, "jobId", job.ID, "error", renewErr)
		return
	}

	now := time.Now().UTC()
	deploymentResults := make([]renewalDeploymentQueueResult, 0)
	deploymentTaskID := ""
	deploymentError := ""
	if candidate.AutoDeploy {
		targets, targetErr := s.store.GetRenewalDeploymentTargets(candidate.CertificateID)
		if targetErr != nil {
			deploymentError = "load deployment targets: " + targetErr.Error()
		} else if len(targets) == 0 {
			// Preserve policies saved by older releases that used one Nginx target.
			targets = []domain.DeploymentTarget{{
				Kind: "nginx", AgentID: candidate.AgentID, ServerName: candidate.ServerName,
				VerifyAddress: candidate.VerifyAddress, VerifyPort: candidate.VerifyPort, HTTPSPort: 443,
			}}
		}
		deploymentResults = s.queueRenewalDeploymentTargets(cert.ID, targets)
		queued, failed, taskIDs, failures := deploymentQueueSummary(deploymentResults)
		if queued > 0 { deploymentTaskID = taskIDs[0] }
		if failed > 0 {
			deploymentError = strings.Join(failures, "; ")
		}
	}
	job.Status = "succeeded"
	job.Result = map[string]any{
		"certificateId": cert.ID, "fingerprintSha256": cert.FingerprintSHA256, "notAfter": cert.NotAfter,
		"deploymentTaskId": deploymentTaskID, "deploymentTaskIds": func() []string {
			_, _, ids, _ := deploymentQueueSummary(deploymentResults)
			return ids
		}(), "deploymentTargets": deploymentResults,
	}
	if deploymentError != "" {
		job.Error = "certificate renewed, but one or more deployment targets could not be queued: " + deploymentError
	}
	job.UpdatedAt = now
	_ = s.store.UpdateJob(job)
	_ = s.store.FinishRenewal(candidate.CertificateID, true, now, 0, "")
	auditResult := "succeeded"
	if deploymentError != "" {
		auditResult = "renewed_deployment_queue_failed"
	} else if deploymentTaskID != "" {
		auditResult = "renewed_deployment_queued"
	}
	s.recordAuditAs("automation", "certificate.auto_renew", candidate.CertificateID, auditResult)
	s.enqueueCertificateNotification(cert, "renewal-succeeded:"+job.ID, notifications.Event{
		Type: "renewal_succeeded", Title: "SSLGuard 证书自动续期成功",
		Message: fmt.Sprintf("域名 %s 已成功续期，新证书有效期至 %s。", strings.Join(cert.Domains, ", "), cert.NotAfter.Format(time.RFC3339)),
		CertificateID: cert.ID, Domains: cert.Domains,
		FingerprintSHA256: cert.FingerprintSHA256, NotAfter: cert.NotAfter, OccurredAt: now,
	}, now)
	queuedTargets, failedTargets, taskIDs, _ := deploymentQueueSummary(deploymentResults)
	if deploymentError != "" && failedTargets > 0 || deploymentError != "" && queuedTargets == 0 && candidate.AutoDeploy {
		s.enqueueCertificateNotification(cert, "auto-deploy-failed:"+job.ID, notifications.Event{
			Type: "auto_deploy_failed", Title: "SSLGuard 部分自动部署目标创建失败",
			Message: fmt.Sprintf("证书 %s 已续期；%d 个部署目标已排队，%d 个目标创建失败：%s", strings.Join(cert.Domains, ", "), queuedTargets, failedTargets, deploymentError),
			CertificateID: cert.ID, Domains: cert.Domains, FingerprintSHA256: cert.FingerprintSHA256, OccurredAt: now,
		}, now)
	}
	if queuedTargets > 0 {
		s.enqueueCertificateNotification(cert, "auto-deploy-queued:"+job.ID, notifications.Event{
			Type: "auto_deploy_queued", Title: "SSLGuard 已下发自动部署任务",
			Message: fmt.Sprintf("证书 %s 已续期，%d 个 Nginx/IIS 部署目标已进入队列（任务：%s）。", strings.Join(cert.Domains, ", "), queuedTargets, strings.Join(taskIDs, ", ")),
			CertificateID: cert.ID, Domains: cert.Domains, FingerprintSHA256: cert.FingerprintSHA256, OccurredAt: now,
		}, now)
	}
	slog.Info("automatic certificate renewal succeeded", "certificateId", cert.ID, "jobId", job.ID, "startedAt", startedAt, "deploymentTaskIds", taskIDs)
}

func renewalRetryDelay(failures int) time.Duration {
	switch failures {
	case 0:
		return time.Hour
	case 1:
		return 6 * time.Hour
	case 2:
		return 12 * time.Hour
	default:
		return 24 * time.Hour
	}
}

func (s *Server) notifyDeploymentTaskFailure(task domain.AgentTask, message string, now time.Time) {
	if task.Kind != "nginx.deploy" && task.Kind != "iis.deploy" {
		return
	}
	var payload struct {
		CertificateID string `json:"certificateId"`
		SiteName string `json:"siteName"`
		ServerName string `json:"serverName"`
	}
	if err := json.Unmarshal(task.Payload, &payload); err != nil || payload.CertificateID == "" {
		return
	}
	cert, err := s.store.GetManagedCertificate(payload.CertificateID)
	if err != nil {
		return
	}
	target := task.Kind + " on Agent " + task.AgentID
	if payload.SiteName != "" { target += " / " + payload.SiteName }
	if payload.ServerName != "" { target += " / " + payload.ServerName }
	if message == "" { message = "deployment execution or TLS verification failed" }
	if len(message) > 1024 { message = message[:1024] }
	s.enqueueCertificateNotification(cert, "deployment-failed:"+task.ID, notifications.Event{
		Type: "auto_deploy_failed", Title: "SSLGuard 部署目标执行失败",
		Message: fmt.Sprintf("证书 %s 的部署目标 %s 执行失败（任务 %s）：%s", strings.Join(cert.Domains, ", "), target, task.ID, message),
		CertificateID: cert.ID, Domains: cert.Domains, FingerprintSHA256: cert.FingerprintSHA256, OccurredAt: now,
	}, now)
}

func (s *Server) enqueueExpiryNotifications(now time.Time) {
	if s.notificationService == nil {
		return
	}
	settings, err := s.notificationService.GetSettings()
	if err != nil || !settings.Enabled {
		return
	}
	certificates, err := s.store.ListManagedCertificates()
	if err != nil {
		slog.Error("list certificates for expiry notifications", "error", err)
		return
	}
	for _, cert := range certificates {
		days := int(math.Ceil(cert.NotAfter.Sub(now).Hours() / 24))
		stage, due := expiryNotificationStage(days)
		if !due {
			continue
		}
		event := notifications.Event{
			Type: "certificate_expiry", Title: "SSLGuard 证书到期提醒",
			Message: fmt.Sprintf("证书 %s 将于 %s 到期，剩余 %d 天。", strings.Join(cert.Domains, ", "), cert.NotAfter.Format(time.RFC3339), days),
			CertificateID: cert.ID, Domains: cert.Domains, FingerprintSHA256: cert.FingerprintSHA256,
			NotAfter: cert.NotAfter, DaysRemaining: days, OccurredAt: now,
		}
		s.enqueueCertificateNotification(cert, fmt.Sprintf("expiry:%d", stage), event, now)
	}
}

func expiryNotificationStage(days int) (int, bool) {
	if days <= 0 {
		return 0, true
	}
	for _, stage := range []int{1, 3, 7, 15, 30} {
		if days <= stage {
			return stage, true
		}
	}
	return 0, false
}

func (s *Server) enqueueCertificateNotification(cert domain.ManagedCertificate, eventKey string, event notifications.Event, now time.Time) {
	if s.notificationService == nil {
		return
	}
	settings, err := s.notificationService.GetSettings()
	if err != nil || !settings.Enabled {
		return
	}
	payload, err := json.Marshal(event)
	if err != nil {
		slog.Error("encode notification event", "error", err)
		return
	}
	_, err = s.store.EnqueueNotificationEvent(domain.NotificationEvent{
		CertificateID: cert.ID, FingerprintSHA256: cert.FingerprintSHA256,
		EventKey: eventKey, EventType: event.Type, Payload: payload,
	}, now)
	if err != nil {
		slog.Error("enqueue notification event", "certificateId", cert.ID, "eventKey", eventKey, "error", err)
	}
}

func (s *Server) deliverPendingNotifications(ctx context.Context, now time.Time) {
	if s.notificationService == nil {
		return
	}
	settings, err := s.notificationService.GetSettings()
	if err != nil || !settings.Enabled {
		return
	}
	events, err := s.store.ClaimNotificationEvents(now, time.Minute, 20)
	if err != nil {
		slog.Error("claim pending notification events", "error", err)
		return
	}
	for _, item := range events {
		if ctx.Err() != nil {
			return
		}
		var event notifications.Event
		if err = json.Unmarshal(item.Payload, &event); err == nil {
			event.ID = item.ID
			err = s.notificationService.Send(ctx, event)
		}
		if err == nil {
			_ = s.store.FinishNotificationEvent(item.ID, true, time.Now().UTC(), 0, "", item.Attempts)
			s.recordAuditAs("automation", "notification.delivery", item.ID, "sent")
			continue
		}
		retry := notificationRetryDelay(item.Attempts)
		_ = s.store.FinishNotificationEvent(item.ID, false, time.Now().UTC(), retry, err.Error(), item.Attempts)
		if item.Attempts >= 10 {
			s.recordAuditAs("automation", "notification.delivery", item.ID, "failed")
		}
		slog.Error("notification delivery failed", "eventId", item.ID, "attempt", item.Attempts, "error", err)
	}
}

func notificationRetryDelay(attempt int) time.Duration {
	switch {
	case attempt <= 1:
		return 15 * time.Minute
	case attempt == 2:
		return time.Hour
	case attempt == 3:
		return 6 * time.Hour
	default:
		return 24 * time.Hour
	}
}

func (s *Server) validateNginxDeployment(agentID string, req nginxDeploymentRequest) (nginxDeploymentPayload, error) {
	agent, err := s.store.GetAgent(agentID)
	if err != nil {
		return nginxDeploymentPayload{}, fmt.Errorf("load deployment Agent: %w", err)
	}
	if !strings.EqualFold(agent.OS, "linux") {
		return nginxDeploymentPayload{}, errors.New("automatic Nginx deployment requires a Linux Agent")
	}
	cert, err := s.store.GetManagedCertificate(req.CertificateID)
	if err != nil {
		return nginxDeploymentPayload{}, fmt.Errorf("load managed certificate: %w", err)
	}
	if cert.Status != "active" {
		return nginxDeploymentPayload{}, errors.New("only active managed certificates can be deployed")
	}
	now := time.Now().UTC()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nginxDeploymentPayload{}, errors.New("managed certificate is not currently valid")
	}
	serverName, err := domain.NormalizeHostname(req.ServerName)
	if err != nil || strings.HasPrefix(serverName, "*.") {
		return nginxDeploymentPayload{}, errors.New("a concrete certificate hostname is required")
	}
	block, _ := pem.Decode(cert.CertificatePEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nginxDeploymentPayload{}, errors.New("managed certificate PEM is invalid")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.VerifyHostname(serverName) != nil {
		return nginxDeploymentPayload{}, errors.New("managed certificate does not cover the selected server name")
	}
	verifyAddress := strings.TrimSpace(req.VerifyAddress)
	if verifyAddress == "" {
		verifyAddress = "127.0.0.1"
	}
	verifyAddress, err = domain.NormalizeHostname(verifyAddress)
	if err != nil {
		return nginxDeploymentPayload{}, errors.New("verification address must be a hostname or IP address without a scheme or port")
	}
	verifyPort := req.VerifyPort
	if verifyPort == 0 {
		verifyPort = 443
	}
	if err = domain.ValidatePort(verifyPort); err != nil {
		return nginxDeploymentPayload{}, err
	}
	return nginxDeploymentPayload{
		CertificateID: cert.ID, ServerName: serverName, VerifyAddress: verifyAddress, VerifyPort: verifyPort,
	}, nil
}

func (s *Server) queueNginxDeploymentTask(agentID string, req nginxDeploymentRequest) (domain.AgentTask, error) {
	payload, err := s.validateNginxDeployment(agentID, req)
	if err != nil {
		return domain.AgentTask{}, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return domain.AgentTask{}, err
	}
	id, err := security.NewID()
	if err != nil {
		return domain.AgentTask{}, err
	}
	now := time.Now().UTC()
	task := domain.AgentTask{
		ID: id, AgentID: agentID, Kind: "nginx.deploy", Payload: raw,
		Status: "queued", MaxAttempts: 2, CreatedAt: now, UpdatedAt: now,
	}
	if err = s.createAgentTask(task); err != nil {
		return domain.AgentTask{}, err
	}
	return task, nil
}
