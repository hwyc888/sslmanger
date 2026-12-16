package domain

import "time"

// ManagedCertificate represents a certificate issued or imported into SSLGuard.
// Secret material is never included in JSON responses.
type ManagedCertificate struct {
	ID                     string    `json:"id"`
	Domains                []string  `json:"domains"`
	CA                     string    `json:"ca"`
	Email                  string    `json:"email"`
	EABKid                 string    `json:"-"`
	Challenge              string    `json:"challenge"`
	DNSProvider            string    `json:"dnsProvider,omitempty"`
	Subject                string    `json:"subject"`
	Issuer                 string    `json:"issuer"`
	SerialNumber           string    `json:"serialNumber"`
	FingerprintSHA256      string    `json:"fingerprintSha256"`
	NotBefore              time.Time `json:"notBefore"`
	NotAfter               time.Time `json:"notAfter"`
	Status                 string    `json:"status"`
	LastIssuedAt           time.Time `json:"lastIssuedAt"`
	CreatedAt              time.Time `json:"createdAt"`
	UpdatedAt              time.Time `json:"updatedAt"`
	CertificatePEM         []byte    `json:"-"`
	IssuerPEM              []byte    `json:"-"`
	PrivateKeyEncrypted    []byte    `json:"-"`
	DNSCredentialEncrypted []byte    `json:"-"`
}

type ACMEAccount struct {
	CAURL               string
	Email               string
	EABKid              string
	PrivateKeyEncrypted []byte
	RegistrationJSON    []byte
	UpdatedAt           time.Time
}

type ManagedCertificateVersion struct {
	ID                string    `json:"id"`
	CertificateID     string    `json:"certificateId"`
	Version           int       `json:"version"`
	Domains            []string  `json:"domains"`
	CA                 string    `json:"ca"`
	Email              string    `json:"email"`
	Challenge          string    `json:"challenge"`
	DNSProvider        string    `json:"dnsProvider,omitempty"`
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SerialNumber       string    `json:"serialNumber"`
	FingerprintSHA256  string    `json:"fingerprintSha256"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	Status             string    `json:"status"`
	LastIssuedAt       time.Time `json:"lastIssuedAt"`
	CreatedAt          time.Time `json:"createdAt"`
	UpdatedAt          time.Time `json:"updatedAt"`
	ReplacedAt         time.Time `json:"replacedAt"`
}
