//go:build pebble_integration

package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestIssueAndRenewAgainstPebble(t *testing.T) {
	runPebbleIssueAndRenew(t, "", "")
}

func TestIssueAndRenewWithEABAgainstPebble(t *testing.T) {
	kid := os.Getenv("SSLGUARD_TEST_ACME_EAB_KID")
	hmac := os.Getenv("SSLGUARD_TEST_ACME_EAB_HMAC")
	if kid == "" || hmac == "" {
		t.Fatal("SSLGUARD_TEST_ACME_EAB_KID and SSLGUARD_TEST_ACME_EAB_HMAC are required")
	}
	runPebbleIssueAndRenew(t, kid, hmac)
}

func runPebbleIssueAndRenew(t *testing.T, eabKid, eabHMAC string) {
	t.Helper()
	directoryURL := os.Getenv("SSLGUARD_TEST_ACME_DIRECTORY_URL")
	if directoryURL == "" {
		t.Fatal("SSLGUARD_TEST_ACME_DIRECTORY_URL must point to the local Pebble ACME directory")
	}

	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	service := New(store, vault, 5002)
	service.directoryURLOverride = directoryURL

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const domainName = "sslguard-pebble.example.test"
	const email = "acme-pebble@example.test"
	issued, err := service.Issue(ctx, IssueRequest{
		Domains: []string{domainName},
		Email: email,
		CA: "letsencrypt-staging",
		Challenge: "http-01",
		EABKid: eabKid,
		EABHMAC: eabHMAC,
	})
	if err != nil {
		t.Fatal("issue certificate through Pebble HTTP-01:", err)
	}
	if issued.CA != "letsencrypt-staging" || issued.Challenge != "http-01" || issued.Status != "active" {
		t.Fatalf("unexpected issued certificate metadata: %#v", issued)
	}
	if len(issued.PrivateKeyEncrypted) == 0 || len(issued.CertificatePEM) == 0 {
		t.Fatal("issued certificate or encrypted private key was not persisted")
	}
	account, err := store.GetACMEAccount(directoryURL, email)
	if err != nil {
		t.Fatal("persist ACME account registration:", err)
	}
	if len(account.PrivateKeyEncrypted) == 0 || len(account.RegistrationJSON) == 0 {
		t.Fatal("ACME account private key or registration was not persisted")
	}
	bundle, err := service.GetBundle(issued.ID)
	if err != nil {
		t.Fatal("decrypt issued certificate bundle:", err)
	}
	leaf, err := certcrypto.ParsePEMCertificate(bundle.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateDomains(leaf, []string{domainName}); err != nil {
		t.Fatal("issued certificate does not cover the requested domain:", err)
	}
	if err := validateKeyPair(leaf, bundle.PrivateKeyPEM); err != nil {
		t.Fatal("issued certificate private key does not match:", err)
	}

	renewed, err := service.Renew(ctx, issued.ID)
	if err != nil {
		t.Fatal("renew certificate through Pebble HTTP-01:", err)
	}
	if renewed.ID != issued.ID {
		t.Fatalf("renewal changed managed certificate ID: before=%s after=%s", issued.ID, renewed.ID)
	}
	if renewed.FingerprintSHA256 == issued.FingerprintSHA256 {
		t.Fatal("Pebble renewal did not replace the issued certificate")
	}
	if renewed.LastIssuedAt.Before(issued.LastIssuedAt) {
		t.Fatalf("renewal timestamp moved backwards: before=%s after=%s", issued.LastIssuedAt, renewed.LastIssuedAt)
	}

	versions, err := store.ListManagedCertificateVersions(issued.ID)
	if err != nil {
		t.Fatal("list certificate version history:", err)
	}
	if len(versions) != 1 || versions[0].FingerprintSHA256 != issued.FingerprintSHA256 {
		t.Fatalf("renewal did not preserve the previous certificate version: %#v", versions)
	}
	if _, err := service.GetBundle(renewed.ID); err != nil {
		t.Fatal("decrypt renewed certificate bundle:", err)
	}
}


type pebbleDNS01Stats struct {
	presentCalls int
	cleanupCalls int
	lastFQDN     string
}

type pebbleDNS01Provider struct {
	managementURL string
	client        *http.Client
	stats         *pebbleDNS01Stats
}

var _ challenge.Provider = (*pebbleDNS01Provider)(nil)

func (p *pebbleDNS01Provider) Present(ctx context.Context, domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(ctx, domain, keyAuth)
	if err := p.post(ctx, "/set-txt", map[string]string{"host": info.EffectiveFQDN, "value": info.Value}); err != nil {
		return err
	}
	p.stats.presentCalls++
	p.stats.lastFQDN = info.EffectiveFQDN
	return nil
}

func (p *pebbleDNS01Provider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(ctx, domain, keyAuth)
	if err := p.post(ctx, "/clear-txt", map[string]string{"host": info.EffectiveFQDN}); err != nil {
		return err
	}
	p.stats.cleanupCalls++
	p.stats.lastFQDN = info.EffectiveFQDN
	return nil
}

func (p *pebbleDNS01Provider) post(ctx context.Context, path string, payload map[string]string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode Pebble DNS challenge request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.managementURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create Pebble DNS challenge request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	client := p.client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("call Pebble DNS challenge endpoint %s: %w", path, err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		responseBody, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("Pebble DNS challenge endpoint %s returned %s: %s", path, response.Status, strings.TrimSpace(string(responseBody)))
	}
	return nil
}

func TestIssueAndRenewDNS01AgainstPebble(t *testing.T) {
	directoryURL := os.Getenv("SSLGUARD_TEST_ACME_DIRECTORY_URL")
	if directoryURL == "" {
		t.Fatal("SSLGUARD_TEST_ACME_DIRECTORY_URL must point to the local Pebble ACME directory")
	}
	challengeServerURL := os.Getenv("SSLGUARD_TEST_CHALLTESTSRV_URL")
	if challengeServerURL == "" {
		t.Fatal("SSLGUARD_TEST_CHALLTESTSRV_URL must point to the local Pebble challenge test server")
	}
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "1")

	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	service := New(store, vault, 5002)
	service.directoryURLOverride = directoryURL
	service.dnsChallengeOptions = []dns01.ChallengeOption{dns01.PropagationWait(0, true)}

	stats := &pebbleDNS01Stats{}
	factoryCalls := 0
	service.dnsProviderFactory = func(name string, credentials map[string]string) (challenge.Provider, error) {
		factoryCalls++
		if name != "cloudflare" {
			return nil, fmt.Errorf("unexpected DNS provider %q", name)
		}
		if credentials["apiToken"] != "pebble-dns01-test-token" {
			return nil, fmt.Errorf("DNS credentials were not restored from the Vault")
		}
		return &pebbleDNS01Provider{
			managementURL: challengeServerURL,
			stats:         stats,
		}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const domainName = "*.sslguard-pebble-dns.example.test"
	const email = "acme-pebble-dns@example.test"
	credentials := map[string]string{"apiToken": "pebble-dns01-test-token"}
	issued, err := service.Issue(ctx, IssueRequest{
		Domains:        []string{domainName},
		Email:          email,
		CA:             "letsencrypt-staging",
		Challenge:      "dns-01",
		DNSProvider:    "cloudflare",
		DNSCredentials: credentials,
	})
	if err != nil {
		t.Fatal("issue wildcard certificate through Pebble DNS-01:", err)
	}
	if issued.CA != "letsencrypt-staging" || issued.Challenge != "dns-01" || issued.DNSProvider != "cloudflare" || issued.Status != "active" {
		t.Fatalf("unexpected DNS-01 certificate metadata: %#v", issued)
	}
	if len(issued.PrivateKeyEncrypted) == 0 || len(issued.DNSCredentialEncrypted) == 0 || len(issued.CertificatePEM) == 0 {
		t.Fatal("issued certificate, private key, or DNS credentials were not persisted")
	}

	storedCredentials, err := vault.Decrypt(dnsCredentialPurpose(issued.ID), issued.DNSCredentialEncrypted)
	if err != nil {
		t.Fatal("decrypt persisted DNS credentials:", err)
	}
	var decodedCredentials map[string]string
	if err = json.Unmarshal(storedCredentials, &decodedCredentials); err != nil {
		t.Fatal("decode persisted DNS credentials:", err)
	}
	if decodedCredentials["apiToken"] != credentials["apiToken"] {
		t.Fatal("Vault did not preserve the DNS credential used for issuance")
	}

	account, err := store.GetACMEAccount(directoryURL, email)
	if err != nil {
		t.Fatal("persist ACME DNS-01 account registration:", err)
	}
	if len(account.PrivateKeyEncrypted) == 0 || len(account.RegistrationJSON) == 0 {
		t.Fatal("ACME account private key or registration was not persisted")
	}
	bundle, err := service.GetBundle(issued.ID)
	if err != nil {
		t.Fatal("decrypt DNS-01 certificate bundle:", err)
	}
	leaf, err := certcrypto.ParsePEMCertificate(bundle.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateDomains(leaf, []string{domainName}); err != nil {
		t.Fatal("issued certificate does not cover the requested wildcard domain:", err)
	}
	if err = validateKeyPair(leaf, bundle.PrivateKeyPEM); err != nil {
		t.Fatal("issued certificate private key does not match:", err)
	}

	renewed, err := service.Renew(ctx, issued.ID)
	if err != nil {
		t.Fatal("renew wildcard certificate through Pebble DNS-01:", err)
	}
	if renewed.ID != issued.ID {
		t.Fatalf("DNS-01 renewal changed managed certificate ID: before=%s after=%s", issued.ID, renewed.ID)
	}
	if renewed.FingerprintSHA256 == issued.FingerprintSHA256 {
		t.Fatal("Pebble DNS-01 renewal did not replace the issued certificate")
	}
	if renewed.LastIssuedAt.Before(issued.LastIssuedAt) {
		t.Fatalf("DNS-01 renewal timestamp moved backwards: before=%s after=%s", issued.LastIssuedAt, renewed.LastIssuedAt)
	}
	if factoryCalls != 2 {
		t.Fatalf("expected the DNS provider to be reconstructed for issuance and renewal, got %d calls", factoryCalls)
	}
	if stats.presentCalls != 2 || stats.cleanupCalls != 2 {
		t.Fatalf("expected two DNS TXT create/cleanup cycles, got present=%d cleanup=%d", stats.presentCalls, stats.cleanupCalls)
	}
	if stats.lastFQDN != "_acme-challenge.sslguard-pebble-dns.example.test." {
		t.Fatalf("unexpected DNS challenge owner name: %q", stats.lastFQDN)
	}

	versions, err := store.ListManagedCertificateVersions(issued.ID)
	if err != nil {
		t.Fatal("list DNS-01 certificate version history:", err)
	}
	if len(versions) != 1 || versions[0].FingerprintSHA256 != issued.FingerprintSHA256 {
		t.Fatalf("DNS-01 renewal did not preserve the previous certificate version: %#v", versions)
	}
	if _, err = service.GetBundle(renewed.ID); err != nil {
		t.Fatal("decrypt renewed DNS-01 certificate bundle:", err)
	}
}
