package acmeissuer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-acme/lego/v5"
	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/http01"
	"github.com/go-acme/lego/v5/registration"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"
	"github.com/hwyc888/sslmanger/internal/domain"
)

type Request struct {
	Domains     []string
	Email       string
	CADirectory string
	Challenge   string
	DNSProvider string
	DNSToken    string
	EABKid      string
	EABHMAC     string
}

type Result struct {
	Domains           []string  `json:"domains"`
	Issuer            string    `json:"issuer"`
	SerialNumber      string    `json:"serialNumber"`
	NotBefore         time.Time `json:"notBefore"`
	NotAfter          time.Time `json:"notAfter"`
	FingerprintSHA256 string    `json:"fingerprintSha256"`
	CertificateFile   string    `json:"certificateFile"`
	PrivateKeyFile    string    `json:"privateKeyFile"`
}

type accountUser struct {
	email        string
	key          *ecdsa.PrivateKey
	registration *acme.ExtendedAccount
}

func (u *accountUser) GetEmail() string                         { return u.email }
func (u *accountUser) GetRegistration() *acme.ExtendedAccount { return u.registration }
func (u *accountUser) GetPrivateKey() crypto.Signer           { return u.key }

func Issue(ctx context.Context, dataDir string, req Request) (Result, error) {
	var out Result
	domains, err := normalizeDomains(req.Domains)
	if err != nil {
		return out, err
	}
	if strings.TrimSpace(req.Email) == "" {
		return out, fmt.Errorf("ACME account email is required")
	}

	directory := strings.TrimSpace(req.CADirectory)
	if directory == "" {
		directory = lego.DirectoryURLLetsEncrypt
	}
	parsedDirectory, err := url.ParseRequestURI(directory)
	if err != nil || parsedDirectory.Scheme != "https" || parsedDirectory.Host == "" {
		return out, fmt.Errorf("ACME directory must be a valid HTTPS URL")
	}

	challengeType := strings.ToLower(strings.TrimSpace(req.Challenge))
	if challengeType == "" {
		challengeType = "http-01"
	}
	if challengeType == "http-01" {
		for _, name := range domains {
			if strings.HasPrefix(name, "*.") {
				return out, fmt.Errorf("wildcard certificates require DNS-01 validation")
			}
		}
	}

	accountID := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(directory)+"\n"+strings.ToLower(req.Email))))
	accountDir := filepath.Join(dataDir, "accounts", accountID[:24])
	user, err := loadAccount(accountDir, req.Email)
	if err != nil {
		return out, err
	}

	config := lego.NewConfig(user)
	config.CADirURL = directory
	client, err := lego.NewClient(config)
	if err != nil {
		return out, fmt.Errorf("create ACME client: %w", err)
	}

	switch challengeType {
	case "http-01":
		if err = client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80")); err != nil {
			return out, fmt.Errorf("configure HTTP-01 challenge: %w", err)
		}
	case "dns-01":
		if strings.ToLower(strings.TrimSpace(req.DNSProvider)) != "cloudflare" {
			return out, fmt.Errorf("DNS-01 currently supports the cloudflare provider")
		}
		if strings.TrimSpace(req.DNSToken) == "" {
			return out, fmt.Errorf("Cloudflare DNS API token is required")
		}
		dnsConfig := cloudflare.NewDefaultConfig()
		dnsConfig.AuthToken = strings.TrimSpace(req.DNSToken)
		provider, providerErr := cloudflare.NewDNSProviderConfig(dnsConfig)
		if providerErr != nil {
			return out, fmt.Errorf("configure Cloudflare DNS provider: %w", providerErr)
		}
		if err = client.Challenge.SetDNS01Provider(provider); err != nil {
			return out, fmt.Errorf("configure DNS-01 challenge: %w", err)
		}
	default:
		return out, fmt.Errorf("unsupported ACME challenge %q", challengeType)
	}

	if user.registration == nil {
		var account *acme.ExtendedAccount
		if strings.TrimSpace(req.EABKid) != "" || strings.TrimSpace(req.EABHMAC) != "" {
			if strings.TrimSpace(req.EABKid) == "" || strings.TrimSpace(req.EABHMAC) == "" {
				return out, fmt.Errorf("both EAB KID and HMAC key are required")
			}
			account, err = client.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{
				TermsOfServiceAgreed: true, Kid: strings.TrimSpace(req.EABKid), HmacEncoded: strings.TrimSpace(req.EABHMAC),
			})
		} else if strings.Contains(strings.ToLower(directory), "zerossl.com") {
			account, err = registration.RegisterWithZeroSSL(ctx, client.Registration, req.Email)
		} else {
			account, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		}
		if err != nil {
			return out, fmt.Errorf("register ACME account: %w", err)
		}
		user.registration = account
		if err = saveAccount(accountDir, user); err != nil {
			return out, fmt.Errorf("save ACME account: %w", err)
		}
	}

	resource, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
		KeyType: certcrypto.EC256,
	})
	if err != nil {
		return out, fmt.Errorf("obtain certificate: %w", err)
	}
	if resource == nil || len(resource.Certificate) == 0 || len(resource.PrivateKey) == 0 {
		return out, fmt.Errorf("ACME server returned an incomplete certificate")
	}

	pair, err := tls.X509KeyPair(resource.Certificate, resource.PrivateKey)
	if err != nil {
		return out, fmt.Errorf("validate issued certificate and private key: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return out, fmt.Errorf("issued certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return out, fmt.Errorf("parse issued certificate: %w", err)
	}

	fingerprint := sha256.Sum256(leaf.Raw)
	slugHash := sha256.Sum256([]byte(strings.Join(domains, "\n")))
	certDir := filepath.Join(dataDir, "issued", fmt.Sprintf("%x", slugHash[:12]), fmt.Sprintf("%X", fingerprint[:8]))
	if err = os.MkdirAll(certDir, 0700); err != nil {
		return out, fmt.Errorf("create certificate directory: %w", err)
	}
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	if err = writeAtomic(certPath, resource.Certificate, 0600); err != nil {
		return out, fmt.Errorf("write certificate: %w", err)
	}
	if err = writeAtomic(keyPath, resource.PrivateKey, 0600); err != nil {
		return out, fmt.Errorf("write private key: %w", err)
	}

	return Result{
		Domains: domains, Issuer: leaf.Issuer.String(), SerialNumber: leaf.SerialNumber.Text(16),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		FingerprintSHA256: fmt.Sprintf("%X", fingerprint),
		CertificateFile: certPath, PrivateKeyFile: keyPath,
	}, nil
}

func normalizeDomains(input []string) ([]string, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("at least one domain is required")
	}
	seen := make(map[string]struct{}, len(input))
	out := make([]string, 0, len(input))
	for _, raw := range input {
		value := strings.TrimSpace(strings.ToLower(raw))
		wildcard := strings.HasPrefix(value, "*.")
		if wildcard {
			value = strings.TrimPrefix(value, "*.")
		}
		host, err := domain.NormalizeHostname(value)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate domain %q: %w", raw, err)
		}
		if wildcard {
			host = "*." + host
		}
		if _, ok := seen[host]; !ok {
			seen[host] = struct{}{}
			out = append(out, host)
		}
	}
	sort.Strings(out)
	return out, nil
}

func loadAccount(dir, email string) (*accountUser, error) {
	user := &accountUser{email: strings.TrimSpace(email)}
	keyPath := filepath.Join(dir, "account.key")
	keyPEM, err := os.ReadFile(keyPath)
	if err == nil {
		block, _ := pem.Decode(keyPEM)
		if block == nil {
			return nil, fmt.Errorf("invalid ACME account key PEM")
		}
		parsed, parseErr := x509.ParsePKCS8PrivateKey(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parse ACME account key: %w", parseErr)
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("unsupported ACME account key type")
		}
		user.key = key
	} else if !os.IsNotExist(err) {
		return nil, err
	} else {
		user.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
	}

	accountPath := filepath.Join(dir, "account.json")
	accountJSON, err := os.ReadFile(accountPath)
	if err == nil {
		var account acme.ExtendedAccount
		if err = json.Unmarshal(accountJSON, &account); err != nil {
			return nil, fmt.Errorf("parse ACME account registration: %w", err)
		}
		if account.Location != "" {
			user.registration = &account
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return user, nil
}

func saveAccount(dir string, user *accountUser) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(user.key)
	if err != nil {
		return err
	}
	if err = writeAtomic(filepath.Join(dir, "account.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return err
	}
	accountJSON, err := json.Marshal(user.registration)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "account.json"), accountJSON, 0600)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
