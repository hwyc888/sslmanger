package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/http01"
	lego "github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
	"github.com/go-acme/lego/v5/registration/zerossl"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

type Service struct {
	store                *storage.Store
	vault                *security.Vault
	http01Port           int
	directoryURLOverride string
	dnsProviderFactory   func(string, map[string]string) (challenge.Provider, error)
	dnsChallengeOptions  []dns01.ChallengeOption
	issueMu              sync.Mutex
}

type IssueRequest struct {
	Domains      []string `json:"domains"`
	Email        string   `json:"email"`
	CA           string   `json:"ca"`
	DirectoryURL string   `json:"directoryUrl,omitempty"`
	CAName       string   `json:"caName,omitempty"`
	Challenge    string   `json:"challenge"`
	DNSProvider    string            `json:"dnsProvider,omitempty"`
	DNSAPIToken    string            `json:"dnsApiToken,omitempty"`
	DNSCredentials map[string]string `json:"dnsCredentials,omitempty"`
	EABKid       string   `json:"eabKid,omitempty"`
	EABHMAC      string   `json:"eabHmacKey,omitempty"`
}

type ImportRequest struct {
	Domains        []string `json:"domains"`
	ReplaceID      string   `json:"replaceId,omitempty"`
	CertificatePEM string   `json:"certificatePem"`
	PrivateKeyPEM  string   `json:"privateKeyPem"`
	IssuerPEM      string   `json:"issuerPem,omitempty"`
	PFXBase64      string   `json:"pfxBase64,omitempty"`
	PFXPassword    string   `json:"pfxPassword,omitempty"`
}

type Bundle struct {
	CertificatePEM []byte
	PrivateKeyPEM  []byte
}

type acmeUser struct {
	email        string
	registration *acme.ExtendedAccount
	privateKey   *ecdsa.PrivateKey
}

func (u *acmeUser) GetEmail() string                       { return u.email }
func (u *acmeUser) GetRegistration() *acme.ExtendedAccount { return u.registration }
func (u *acmeUser) GetPrivateKey() crypto.Signer           { return u.privateKey }

// New creates the certificate issuance service. HTTP-01 binds the configured
// port only while the ACME challenge is active; DNS-01 does not need inbound ports.
func New(store *storage.Store, vault *security.Vault, http01Port int) *Service {
	if http01Port <= 0 || http01Port > 65535 {
		http01Port = 80
	}
	return &Service{store: store, vault: vault, http01Port: http01Port, dnsProviderFactory: newDNS01Provider}
}

func (s *Service) Issue(ctx context.Context, req IssueRequest) (domain.ManagedCertificate, error) {
	return s.issue(ctx, req, nil)
}

func (s *Service) Renew(ctx context.Context, id string) (domain.ManagedCertificate, error) {
	existing, err := s.store.GetManagedCertificate(id)
	if err != nil {
		return domain.ManagedCertificate{}, err
	}
	if existing.CA == "manual" {
		return domain.ManagedCertificate{}, errors.New("manually imported certificates cannot be renewed by ACME")
	}
	dnsCredentials := map[string]string{}
	if len(existing.DNSCredentialEncrypted) > 0 {
		dnsCredentialBytes, decryptErr := s.vault.Decrypt(dnsCredentialPurpose(existing.ID), existing.DNSCredentialEncrypted)
		if decryptErr != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("decrypt DNS credential: %w", decryptErr)
		}
		dnsCredentials = decodeDNSCredentials(dnsCredentialBytes)
	}
	req := IssueRequest{Domains: existing.Domains, Email: existing.Email, CA: existing.CA, Challenge: existing.Challenge, DNSProvider: existing.DNSProvider, DNSCredentials: dnsCredentials, EABKid: existing.EABKid}
	if strings.HasPrefix(existing.CA, "custom:") {
		req.CA = "custom"
		req.DirectoryURL = strings.TrimPrefix(existing.CA, "custom:")
	}
	return s.issue(ctx, req, &existing)
}

func (s *Service) Import(ctx context.Context, req ImportRequest) (domain.ManagedCertificate, error) {
	if req.PFXBase64 != "" {
		return s.importPFX(ctx, req)
	}
	if len(req.CertificatePEM) == 0 || len(req.PrivateKeyPEM) == 0 {
		return domain.ManagedCertificate{}, errors.New("certificatePem and privateKeyPem are required")
	}
	if len(req.CertificatePEM) > 1024*1024 || len(req.PrivateKeyPEM) > 1024*1024 || len(req.IssuerPEM) > 1024*1024 {
		return domain.ManagedCertificate{}, errors.New("certificate, private key and issuer PEM files must each be 1 MiB or smaller")
	}
	if req.IssuerPEM != "" {
		if _, err := certcrypto.ParsePEMBundle([]byte(req.IssuerPEM)); err != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("parse issuer certificate chain: %w", err)
		}
	}
	domains, err := normalizeDomains(req.Domains)
	if err != nil {
		return domain.ManagedCertificate{}, err
	}
	leaf, err := certcrypto.ParsePEMCertificate([]byte(req.CertificatePEM))
	if err != nil {
		return domain.ManagedCertificate{}, fmt.Errorf("parse certificate: %w", err)
	}
	if err = validateDomains(leaf, domains); err != nil {
		return domain.ManagedCertificate{}, err
	}
	if now := time.Now().UTC(); now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return domain.ManagedCertificate{}, errors.New("imported certificate is not currently valid")
	}
	if err = validateKeyPair(leaf, []byte(req.PrivateKeyPEM)); err != nil {
		return domain.ManagedCertificate{}, err
	}
	now := time.Now().UTC()
	id := req.ReplaceID
	createdAt := now
	if id != "" {
		existing, getErr := s.store.GetManagedCertificate(id)
		if getErr != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("load certificate to replace: %w", getErr)
		}
		if !sameCertificateDomains(existing.Domains, domains) {
			return domain.ManagedCertificate{}, errors.New("replacement certificate must cover exactly the same managed domains")
		}
		createdAt = existing.CreatedAt
	} else {
		id, err = security.NewID()
		if err != nil {
			return domain.ManagedCertificate{}, err
		}
	}
	keyEncrypted, err := s.vault.Encrypt(privateKeyPurpose(id), []byte(req.PrivateKeyPEM))
	if err != nil {
		return domain.ManagedCertificate{}, err
	}
	issuer := []byte(req.IssuerPEM)
	if len(issuer) == 0 {
		issuer = []byte(req.CertificatePEM)
	}
	cert := domain.ManagedCertificate{
		ID: id, Domains: domains, CA: "manual", Challenge: "manual", Subject: leaf.Subject.String(),
		Issuer: leaf.Issuer.String(), SerialNumber: leaf.SerialNumber.Text(16),
		FingerprintSHA256: fingerprint(leaf), NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		Status: "active", LastIssuedAt: now, CreatedAt: createdAt, UpdatedAt: now,
		CertificatePEM: []byte(req.CertificatePEM), IssuerPEM: issuer, PrivateKeyEncrypted: keyEncrypted, DNSCredentialEncrypted: []byte{},
	}
	if len(cert.IssuerPEM) == 0 {
		cert.IssuerPEM = []byte{}
	}
	if err = s.store.SaveManagedCertificate(cert); err != nil {
		return domain.ManagedCertificate{}, err
	}
	return cert, nil
}

func sameCertificateDomains(existing, replacement []string) bool {
	if len(existing) != len(replacement) {
		return false
	}
	left := append([]string(nil), existing...)
	right := append([]string(nil), replacement...)
	sort.Strings(left)
	sort.Strings(right)
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func (s *Service) GetBundle(id string) (Bundle, error) {
	cert, err := s.store.GetManagedCertificate(id)
	if err != nil {
		return Bundle{}, err
	}
	key, err := s.vault.Decrypt(privateKeyPurpose(id), cert.PrivateKeyEncrypted)
	if err != nil {
		return Bundle{}, fmt.Errorf("decrypt certificate private key: %w", err)
	}
	return Bundle{CertificatePEM: cert.CertificatePEM, PrivateKeyPEM: key}, nil
}

func (s *Service) issue(ctx context.Context, req IssueRequest, existing *domain.ManagedCertificate) (domain.ManagedCertificate, error) {
	s.issueMu.Lock()
	defer s.issueMu.Unlock()

	domains, err := normalizeDomains(req.Domains)
	if err != nil {
		return domain.ManagedCertificate{}, err
	}
	email := strings.TrimSpace(req.Email)
	req.EABKid = strings.TrimSpace(req.EABKid)
	req.EABHMAC = strings.TrimSpace(req.EABHMAC)
	if !strings.Contains(email, "@") || len(email) > 254 {
		return domain.ManagedCertificate{}, errors.New("a valid contact email is required")
	}
	caCode := strings.ToLower(strings.TrimSpace(req.CA))
	if caCode == "" {
		caCode = lego.CodeLetsEncrypt
	}
	customDirectory := strings.TrimSpace(req.DirectoryURL)
	if customDirectory == "" && strings.HasPrefix(caCode, "custom:") {
		customDirectory = strings.TrimPrefix(caCode, "custom:")
	}
	caURL := s.directoryURLOverride
	if customDirectory != "" {
		parsed, parseErr := validateDirectoryURL(customDirectory)
		if parseErr != nil {
			return domain.ManagedCertificate{}, parseErr
		}
		caURL = parsed.String()
		caCode = "custom"
	} else if caURL == "" {
		caURL, err = lego.GetDirectoryURL(caCode)
		if err != nil {
			return domain.ManagedCertificate{}, err
		}
	}
	parsedCA, err := url.Parse(caURL)
	if err != nil || parsedCA.Scheme != "https" || parsedCA.Host == "" {
		return domain.ManagedCertificate{}, errors.New("ACME directory must use HTTPS")
	}
	challengeType := strings.ToLower(strings.TrimSpace(req.Challenge))
	if challengeType == "" {
		challengeType = "http-01"
	}
	if challengeType != "http-01" && challengeType != "dns-01" {
		return domain.ManagedCertificate{}, errors.New("challenge must be http-01 or dns-01")
	}
	for _, name := range domains {
		if strings.HasPrefix(name, "*.") && challengeType != "dns-01" {
			return domain.ManagedCertificate{}, errors.New("wildcard certificates require DNS-01 validation")
		}
	}
	dnsProviderName := normalizeDNSProvider(req.DNSProvider)
	if challengeType == "dns-01" {
		if dnsProviderName == "" {
			return domain.ManagedCertificate{}, errors.New("select a supported DNS-01 provider")
		}
		if len(req.DNSCredentials) == 0 && req.DNSAPIToken != "" {
			req.DNSCredentials = map[string]string{"apiToken": req.DNSAPIToken}
		}
		if len(req.DNSCredentials) == 0 && (existing == nil || len(existing.DNSCredentialEncrypted) == 0) {
			return domain.ManagedCertificate{}, errors.New("DNS provider credentials are required")
		}
	}

	var account *acmeUser
	stored, getErr := s.store.GetACMEAccount(caURL, email, req.EABKid)
	if getErr == nil {
		keyPEM, decryptErr := s.vault.Decrypt(accountKeyPurpose(caURL, email, req.EABKid), stored.PrivateKeyEncrypted)
		if decryptErr != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("decrypt ACME account key: %w", decryptErr)
		}
		parsedKey, parseErr := certcrypto.ParsePEMPrivateKey(keyPEM)
		if parseErr != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("parse ACME account key: %w", parseErr)
		}
		key, ok := parsedKey.(*ecdsa.PrivateKey)
		if !ok {
			return domain.ManagedCertificate{}, errors.New("unsupported ACME account key type")
		}
		var registration acme.ExtendedAccount
		if err = json.Unmarshal(stored.RegistrationJSON, &registration); err != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("decode ACME account registration: %w", err)
		}
		account = &acmeUser{email: email, registration: &registration, privateKey: key}
	} else if errors.Is(getErr, sql.ErrNoRows) {
		key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("generate ACME account key: %w", keyErr)
		}
		account = &acmeUser{email: email, privateKey: key}
	} else {
		return domain.ManagedCertificate{}, getErr
	}

	config := lego.NewConfig(account)
	config.CADirURL = caURL
	if customDirectory != "" {
		config.HTTPClient = NewDirectoryHTTPClient()
	}
	client, err := lego.NewClient(config)
	if err != nil {
		return domain.ManagedCertificate{}, fmt.Errorf("create ACME client: %w", err)
	}
	if account.registration == nil {
		account.registration, err = s.registerAccount(ctx, client, account, caCode, req)
		if err != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("register ACME account: %w", err)
		}
		keyDER, marshalErr := x509.MarshalPKCS8PrivateKey(account.privateKey)
		if marshalErr != nil {
			return domain.ManagedCertificate{}, marshalErr
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		keyEncrypted, encryptErr := s.vault.Encrypt(accountKeyPurpose(caURL, email, req.EABKid), keyPEM)
		if encryptErr != nil {
			return domain.ManagedCertificate{}, encryptErr
		}
		registrationJSON, marshalErr := json.Marshal(account.registration)
		if marshalErr != nil {
			return domain.ManagedCertificate{}, marshalErr
		}
		if err = s.store.SaveACMEAccount(domain.ACMEAccount{CAURL: caURL, Email: email, EABKid: req.EABKid, PrivateKeyEncrypted: keyEncrypted, RegistrationJSON: registrationJSON, UpdatedAt: time.Now().UTC()}); err != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("save ACME account: %w", err)
		}
	}

	if challengeType == "http-01" {
		if err = client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", fmt.Sprintf("%d", s.http01Port))); err != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("configure HTTP-01 provider: %w", err)
		}
	} else {
		credentials := req.DNSCredentials
		if len(credentials) == 0 && req.DNSAPIToken != "" {
			credentials = map[string]string{"apiToken": req.DNSAPIToken}
		}
		if len(credentials) == 0 && existing != nil {
			decrypted, decryptErr := s.vault.Decrypt(dnsCredentialPurpose(existing.ID), existing.DNSCredentialEncrypted)
			if decryptErr != nil {
				return domain.ManagedCertificate{}, fmt.Errorf("decrypt DNS credential: %w", decryptErr)
			}
			credentials = decodeDNSCredentials(decrypted)
		}
		providerFactory := s.dnsProviderFactory
		if providerFactory == nil {
			providerFactory = newDNS01Provider
		}
		provider, providerErr := providerFactory(dnsProviderName, credentials)
		if providerErr != nil {
			return domain.ManagedCertificate{}, providerErr
		}
		if err = client.Challenge.SetDNS01Provider(provider, s.dnsChallengeOptions...); err != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("configure DNS-01 provider: %w", err)
		}
	}

	obtain := certificate.ObtainRequest{Domains: domains, Bundle: true, KeyType: certcrypto.EC256}
	if existing != nil {
		oldKeyPEM, decryptErr := s.vault.Decrypt(privateKeyPurpose(existing.ID), existing.PrivateKeyEncrypted)
		if decryptErr != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("decrypt existing certificate key: %w", decryptErr)
		}
		oldKey, parseErr := certcrypto.ParsePEMPrivateKey(oldKeyPEM)
		if parseErr != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("parse existing certificate key: %w", parseErr)
		}
		obtain.PrivateKey = oldKey
	}
	resource, err := client.Certificate.Obtain(ctx, obtain)
	if err != nil {
		return domain.ManagedCertificate{}, fmt.Errorf("ACME certificate issuance failed: %w", err)
	}
	leaf, err := certcrypto.ParsePEMCertificate(resource.Certificate)
	if err != nil {
		return domain.ManagedCertificate{}, fmt.Errorf("parse issued certificate: %w", err)
	}
	if err = validateDomains(leaf, domains); err != nil {
		return domain.ManagedCertificate{}, err
	}
	if err = validateKeyPair(leaf, resource.PrivateKey); err != nil {
		return domain.ManagedCertificate{}, err
	}
	if shouldVerifyIssuedChain(caCode) {
		if err = verifyChain(resource.Certificate, resource.IssuerCertificate); err != nil {
			return domain.ManagedCertificate{}, fmt.Errorf("issued certificate chain validation failed: %w", err)
		}
	}
	if time.Now().UTC().Before(leaf.NotBefore) || !time.Now().UTC().Before(leaf.NotAfter) {
		return domain.ManagedCertificate{}, errors.New("issued certificate is not currently valid")
	}

	id := ""
	created := time.Now().UTC()
	if existing != nil {
		id = existing.ID
		created = existing.CreatedAt
	} else {
		id, err = security.NewID()
		if err != nil {
			return domain.ManagedCertificate{}, err
		}
	}
	keyEncrypted, err := s.vault.Encrypt(privateKeyPurpose(id), resource.PrivateKey)
	if err != nil {
		return domain.ManagedCertificate{}, err
	}
	var dnsEncrypted = []byte{}
	dnsProvider := ""
	if challengeType == "dns-01" {
		dnsProvider = dnsProviderName
		credentials := req.DNSCredentials
		if len(credentials) == 0 && req.DNSAPIToken != "" {
			credentials = map[string]string{"apiToken": req.DNSAPIToken}
		}
		if len(credentials) == 0 && existing != nil {
			plain, decryptErr := s.vault.Decrypt(dnsCredentialPurpose(existing.ID), existing.DNSCredentialEncrypted)
			if decryptErr != nil {
				return domain.ManagedCertificate{}, decryptErr
			}
			credentials = decodeDNSCredentials(plain)
		}
		credentialJSON, marshalErr := json.Marshal(credentials)
		if marshalErr != nil {
			return domain.ManagedCertificate{}, marshalErr
		}
		dnsEncrypted, err = s.vault.Encrypt(dnsCredentialPurpose(id), credentialJSON)
		if err != nil {
			return domain.ManagedCertificate{}, err
		}
	}
	now := time.Now().UTC()
	storedCA := caCode
	if customDirectory != "" {
		storedCA = "custom:" + caURL
	}
	cert := domain.ManagedCertificate{
		ID: id, Domains: domains, CA: storedCA, Email: email, EABKid: req.EABKid, Challenge: challengeType, DNSProvider: dnsProvider,
		Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(), SerialNumber: leaf.SerialNumber.Text(16),
		FingerprintSHA256: fingerprint(leaf), NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		Status: "active", LastIssuedAt: now, CreatedAt: created, UpdatedAt: now,
		CertificatePEM: resource.Certificate, IssuerPEM: resource.IssuerCertificate,
		PrivateKeyEncrypted: keyEncrypted, DNSCredentialEncrypted: dnsEncrypted,
	}
	if len(cert.IssuerPEM) == 0 {
		cert.IssuerPEM = []byte{}
	}
	if err = s.store.SaveManagedCertificate(cert); err != nil {
		return domain.ManagedCertificate{}, fmt.Errorf("save issued certificate: %w", err)
	}
	return cert, nil
}

func (s *Service) registerAccount(ctx context.Context, client *lego.Client, account *acmeUser, caCode string, req IssueRequest) (*acme.ExtendedAccount, error) {
	metadata := client.GetServerMetadata()
	if caCode == lego.CodeZeroSSL && req.EABKid == "" && req.EABHMAC == "" {
		eab, err := zerossl.NewClient().GenerateEABFromEmail(ctx, account.email)
		if err != nil {
			return nil, fmt.Errorf("generate ZeroSSL EAB: %w", err)
		}
		return client.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{
			TermsOfServiceAgreed: true, Kid: eab.Kid, HmacEncoded: eab.HmacKey,
		})
	}
	if metadata.ExternalAccountRequired || req.EABKid != "" || req.EABHMAC != "" {
		if req.EABKid == "" || req.EABHMAC == "" {
			return nil, errors.New("this CA requires both EAB KID and HMAC key")
		}
		return client.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{
			TermsOfServiceAgreed: true, Kid: req.EABKid, HmacEncoded: req.EABHMAC,
		})
	}
	return client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
}

func shouldVerifyIssuedChain(caCode string) bool {
	return caCode != lego.CodeLetsEncryptStaging && caCode != lego.CodeGoogleTrustStaging
}

func normalizeDomains(values []string) ([]string, error) {
	if len(values) == 0 || len(values) > 100 {
		return nil, errors.New("between 1 and 100 domains are required")
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		domainName := strings.ToLower(strings.TrimSpace(value))
		if strings.HasPrefix(domainName, "*.") {
			remainder, err := domain.NormalizeHostname(strings.TrimPrefix(domainName, "*."))
			if err != nil || !strings.Contains(remainder, ".") {
				return nil, fmt.Errorf("invalid wildcard domain %q", value)
			}
			domainName = "*." + remainder
		} else {
			var err error
			domainName, err = domain.NormalizeHostname(domainName)
			if err != nil || !strings.Contains(domainName, ".") {
				return nil, fmt.Errorf("invalid domain %q", value)
			}
		}
		if _, exists := seen[domainName]; exists {
			continue
		}
		seen[domainName] = struct{}{}
		result = append(result, domainName)
	}
	sort.Strings(result)
	return result, nil
}

func validateDomains(cert *x509.Certificate, domains []string) error {
	for _, requested := range domains {
		if strings.HasPrefix(requested, "*.") {
			found := false
			for _, san := range cert.DNSNames {
				if strings.EqualFold(san, requested) {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("issued certificate is missing requested SAN %q", requested)
			}
			continue
		}
		if err := cert.VerifyHostname(requested); err != nil {
			return fmt.Errorf("issued certificate does not cover %q: %w", requested, err)
		}
	}
	return nil
}

func validateKeyPair(cert *x509.Certificate, keyPEM []byte) error {
	key, err := certcrypto.ParsePEMPrivateKey(keyPEM)
	if err != nil {
		return fmt.Errorf("parse certificate private key: %w", err)
	}
	certPublic, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return err
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	if !bytes.Equal(certPublic, keyPublic) {
		return errors.New("certificate and private key do not match")
	}
	return nil
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func accountKeyPurpose(caURL, email, eabKid string) string {
	return security.ACMEAccountKeyPurposeWithEAB(caURL, email, eabKid)
}
func privateKeyPurpose(id string) string {
	return security.ManagedCertificatePrivateKeyPurpose(id)
}
func dnsCredentialPurpose(id string) string {
	return security.ManagedCertificateDNSCredentialPurpose(id)
}

func verifyChain(certificatePEM, issuerPEM []byte) error {
	certificates, err := certcrypto.ParsePEMBundle(certificatePEM)
	if err != nil {
		return err
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certificates[1:] {
		intermediates.AddCert(cert)
	}
	if len(issuerPEM) > 0 {
		issuers, parseErr := certcrypto.ParsePEMBundle(issuerPEM)
		if parseErr == nil {
			for _, issuer := range issuers {
				intermediates.AddCert(issuer)
			}
		}
	}
	_, err = certificates[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func (s *Service) importPFX(ctx context.Context, req ImportRequest) (domain.ManagedCertificate, error) {
	pfxData, err := base64.StdEncoding.DecodeString(req.PFXBase64)
	if err != nil {
		return domain.ManagedCertificate{}, fmt.Errorf("decode PFX base64: %w", err)
	}
	if len(pfxData) == 0 || len(pfxData) > 2*1024*1024 {
		return domain.ManagedCertificate{}, errors.New("PFX file must be between 1 byte and 2 MiB")
	}
	privateKey, leaf, chain, err := pkcs12.DecodeChain(pfxData, req.PFXPassword)
	if err != nil {
		return domain.ManagedCertificate{}, fmt.Errorf("decode PFX: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return domain.ManagedCertificate{}, fmt.Errorf("encode PFX private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	var fullchainPEM bytes.Buffer
	if err = pem.Encode(&fullchainPEM, &pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}); err != nil {
		return domain.ManagedCertificate{}, err
	}
	var issuerPEM bytes.Buffer
	for _, issuer := range chain {
		block := &pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw}
		if err = pem.Encode(&issuerPEM, block); err != nil {
			return domain.ManagedCertificate{}, err
		}
		if err = pem.Encode(&fullchainPEM, block); err != nil {
			return domain.ManagedCertificate{}, err
		}
	}
	req.CertificatePEM = fullchainPEM.String()
	req.PrivateKeyPEM = string(keyPEM)
	req.IssuerPEM = issuerPEM.String()
	req.PFXBase64 = ""
	req.PFXPassword = ""
	return s.Import(ctx, req)
}

func (s *Service) ValidateStoredSecrets() error {
	certificates, err := s.store.ListManagedCertificates()
	if err != nil {
		return err
	}
	for _, cert := range certificates {
		if len(cert.PrivateKeyEncrypted) > 0 {
			plain, decryptErr := s.vault.Decrypt(privateKeyPurpose(cert.ID), cert.PrivateKeyEncrypted)
			if decryptErr != nil {
				return fmt.Errorf("validate managed certificate %s private key: %w", cert.ID, decryptErr)
			}
			zeroBytes(plain)
		}
		if len(cert.DNSCredentialEncrypted) > 0 {
			plain, decryptErr := s.vault.Decrypt(dnsCredentialPurpose(cert.ID), cert.DNSCredentialEncrypted)
			if decryptErr != nil {
				return fmt.Errorf("validate managed certificate %s DNS credential: %w", cert.ID, decryptErr)
			}
			zeroBytes(plain)
		}
	}

	versions, err := s.store.ListManagedCertificateVersionSecrets()
	if err != nil {
		return err
	}
	for _, version := range versions {
		if len(version.PrivateKeyEncrypted) > 0 {
			plain, decryptErr := s.vault.Decrypt(privateKeyPurpose(version.CertificateID), version.PrivateKeyEncrypted)
			if decryptErr != nil {
				return fmt.Errorf("validate certificate version for %s private key: %w", version.CertificateID, decryptErr)
			}
			zeroBytes(plain)
		}
		if len(version.DNSCredentialEncrypted) > 0 {
			plain, decryptErr := s.vault.Decrypt(dnsCredentialPurpose(version.CertificateID), version.DNSCredentialEncrypted)
			if decryptErr != nil {
				return fmt.Errorf("validate certificate version for %s DNS credential: %w", version.CertificateID, decryptErr)
			}
			zeroBytes(plain)
		}
	}

	accounts, err := s.store.ListACMEAccounts()
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if len(account.PrivateKeyEncrypted) == 0 {
			continue
		}
		plain, decryptErr := s.vault.Decrypt(accountKeyPurpose(account.CAURL, account.Email, account.EABKid), account.PrivateKeyEncrypted)
		if decryptErr != nil {
			return fmt.Errorf("validate ACME account key for %s: %w", account.Email, decryptErr)
		}
		zeroBytes(plain)
	}
	return nil
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
