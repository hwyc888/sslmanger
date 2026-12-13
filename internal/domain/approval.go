package domain

import "time"

type ApprovalRequest struct {
	ID               string     `json:"id"`
	Action           string     `json:"action"`
	TargetID         string     `json:"targetId,omitempty"`
	Resource         string     `json:"resource"`
	Summary          string     `json:"summary"`
	RequesterID      string     `json:"requesterId"`
	RequesterName    string     `json:"requesterName"`
	Status           string     `json:"status"`
	CreatedAt        time.Time  `json:"createdAt"`
	ExpiresAt        time.Time  `json:"expiresAt"`
	ReviewedBy       string     `json:"reviewedBy,omitempty"`
	ReviewedAt       *time.Time `json:"reviewedAt,omitempty"`
	ReviewComment    string     `json:"reviewComment,omitempty"`
	ResultID         string     `json:"resultId,omitempty"`
	Error            string     `json:"error,omitempty"`
	PayloadEncrypted []byte     `json:"-"`
}
