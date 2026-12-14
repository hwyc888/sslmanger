package domain

import (
	"encoding/json"
	"time"
)

type Domain struct {
	ID          string     `json:"id"`
	Hostname    string     `json:"hostname"`
	Port        int        `json:"port"`
	SNI         string     `json:"sni"`
	GroupID     string     `json:"groupId"`
	Status      string     `json:"status"`
	LastProbeAt *time.Time `json:"lastProbeAt,omitempty"`
	LastError   string     `json:"lastError,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
}

type DomainGroup struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	DomainCount int       `json:"domainCount"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type Certificate struct {
	ID                string    `json:"id"`
	DomainID          string    `json:"domainId"`
	Hostname          string    `json:"hostname"`
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	SerialNumber      string    `json:"serialNumber"`
	FingerprintSHA256 string    `json:"fingerprintSha256"`
	DNSNames          []string  `json:"dnsNames"`
	NotBefore         time.Time `json:"notBefore"`
	NotAfter          time.Time `json:"notAfter"`
	ChainLength       int       `json:"chainLength"`
	ChainValid        bool      `json:"chainValid"`
	ChainError        string    `json:"chainError,omitempty"`
	DiscoveredAt      time.Time `json:"discoveredAt"`
}

type Job struct {
	ID        string    `json:"id"`
	DomainID  string    `json:"domainId"`
	Kind      string    `json:"kind"`
	Status    string    `json:"status"`
	Result    any       `json:"result,omitempty"`
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type Agent struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	OS        string    `json:"os"`
	Arch      string    `json:"arch"`
	Version   string    `json:"version"`
	Status    string    `json:"status"`
	LastSeen  time.Time `json:"lastSeen"`
	CreatedAt time.Time `json:"createdAt"`
}


type AgentTask struct {
	ID             string          `json:"id"`
	AgentID        string          `json:"agentId"`
	Kind           string          `json:"kind"`
	Payload        json.RawMessage `json:"payload"`
	Signature      string          `json:"-"`
	Status         string          `json:"status"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"maxAttempts"`
	LeaseToken     string          `json:"-"`
	LeaseExpiresAt *time.Time      `json:"leaseExpiresAt,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	Error          string          `json:"error,omitempty"`
	CreatedAt      time.Time       `json:"createdAt"`
	UpdatedAt      time.Time       `json:"updatedAt"`
	CompletedAt    *time.Time      `json:"completedAt,omitempty"`
	RetryOf        string          `json:"retryOf,omitempty"`
	RetriedBy      string          `json:"retriedBy,omitempty"`
}
