package domain

import (
	"encoding/json"
	"time"
)

type DeploymentTarget struct {
	Kind          string `json:"kind"`
	AgentID       string `json:"agentId"`
	SiteName      string `json:"siteName,omitempty"`
	ServerName    string `json:"serverName"`
	HTTPSPort     int    `json:"httpsPort,omitempty"`
	VerifyAddress string `json:"verifyAddress"`
	VerifyPort    int    `json:"verifyPort"`
}

type RenewalPolicy struct {
	CertificateID       string             `json:"certificateId"`
	Enabled             bool               `json:"enabled"`
	RenewBeforeDays     int                `json:"renewBeforeDays"`
	AutoDeploy          bool               `json:"autoDeploy"`
	DeploymentTargets   []DeploymentTarget `json:"deploymentTargets,omitempty"`
	AgentID             string             `json:"agentId,omitempty"`
	ServerName          string             `json:"serverName,omitempty"`
	VerifyAddress       string             `json:"verifyAddress,omitempty"`
	VerifyPort          int                `json:"verifyPort,omitempty"`
	ConsecutiveFailures int                `json:"consecutiveFailures"`
	NextAttemptAt       *time.Time         `json:"nextAttemptAt,omitempty"`
	LastAttemptAt       *time.Time         `json:"lastAttemptAt,omitempty"`
	LastSuccessAt       *time.Time         `json:"lastSuccessAt,omitempty"`
	LastError           string             `json:"lastError,omitempty"`
	UpdatedAt           time.Time          `json:"updatedAt"`
}

type RenewalCandidate struct {
	CertificateID       string
	RenewBeforeDays     int
	AutoDeploy          bool
	AgentID             string
	ServerName          string
	VerifyAddress       string
	VerifyPort          int
	ConsecutiveFailures int
}

type NotificationEvent struct {
	ID               string          `json:"id"`
	CertificateID    string          `json:"certificateId"`
	FingerprintSHA256 string         `json:"fingerprintSha256"`
	EventKey         string          `json:"eventKey"`
	EventType        string          `json:"eventType"`
	Payload          json.RawMessage `json:"payload"`
	Status           string          `json:"status"`
	Attempts         int             `json:"attempts"`
	NextAttemptAt    time.Time       `json:"nextAttemptAt"`
	LastError        string          `json:"lastError,omitempty"`
	CreatedAt        time.Time       `json:"createdAt"`
	SentAt           *time.Time      `json:"sentAt,omitempty"`
}

type AccessToken struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
	AgentIDs []string `json:"agentIds,omitempty"`
	CertificateIDs []string `json:"certificateIds,omitempty"`
	DomainIDs []string `json:"domainIds,omitempty"`
	Scoped bool `json:"scoped"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
}
