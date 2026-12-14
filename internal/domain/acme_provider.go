package domain

import "time"

type CustomACMEProvider struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	DirectoryURL string `json:"directoryUrl"`
	EABRequired bool    `json:"eabRequired"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}
