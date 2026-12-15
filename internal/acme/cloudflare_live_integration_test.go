//go:build cloudflare_live_integration

package acme

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

const cloudflareAPIBaseURL = "https://api.cloudflare.com/client/v4"

func TestCloudflareLiveWildcardIssueAndRenew(t *testing.T) {
	token := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN"))
	zone := strings.TrimSpace(os.Getenv("CLOUDFLARE_TEST_ZONE"))
	email := strings.TrimSpace(os.Getenv("ACME_CONTACT_EMAIL"))
	if token == "" && zone == "" && email == "" {
		t.Skip("set CLOUDFLARE_API_TOKEN, CLOUDFLARE_TEST_ZONE, and ACME_CONTACT_EMAIL to run live Cloudflare acceptance")
	}
	if token == "" || zone == "" || email == "" {
		t.Fatal("all three live Cloudflare acceptance environment variables must be set")
	}

	normalizedZones, err := normalizeDomains([]string{zone})
	if err != nil || len(normalizedZones) != 1 || strings.HasPrefix(normalizedZones[0], "*.") {
		t.Fatalf("CLOUDFLARE_TEST_ZONE must be a valid DNS zone name: %q", zone)
	}
	zone = normalizedZones[0]

	randomSuffix := make([]byte, 6)
	if _, err := rand.Read(randomSuffix); err != nil {
		t.Fatalf("generate isolated Cloudflare test subdomain: %v", err)
	}
	testDomain := "sslguard-live-" + hex.EncodeToString(randomSuffix) + "." + zone
	wildcardDomain := "*." + testDomain
	challengeOwner := "_acme-challenge." + testDomain

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if err := assertCloudflareTXTRecordsAbsent(cleanupCtx, token, zone, challengeOwner); err != nil {
			t.Errorf("final Cloudflare TXT cleanup check failed: %v", err)
		}
	})

	dnsCredentials := map[string]string{"apiToken": token}
	probe, err := TestDNSProvider(ctx, "cloudflare", testDomain, dnsCredentials)
	if err != nil {
		t.Fatalf("Cloudflare DNS permission probe failed: %s", redactCloudflareLiveSecret(err, token))
	}
	if !probe.TXTRecordCreated || !probe.TXTRecordRemoved || probe.CleanupPending {
		t.Fatalf("Cloudflare DNS permission probe did not create and remove its TXT record: %#v", probe)
	}
	if err := assertCloudflareTXTRecordsAbsent(ctx, token, zone, challengeOwner); err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatalf("open temporary acceptance database: %v", err)
	}
	defer store.Close()

	vault, err := security.NewVault(dataDir)
	if err != nil {
		t.Fatalf("create temporary acceptance vault: %v", err)
	}
	service := New(store, vault, 80)

	issued, err := service.Issue(ctx, IssueRequest{
		Domains:        []string{wildcardDomain},
		Email:          email,
		CA:             "letsencrypt-staging",
		Challenge:      "dns-01",
		DNSProvider:    "cloudflare",
		DNSCredentials: dnsCredentials,
	})
	if err != nil {
		t.Fatalf("Cloudflare wildcard staging issuance failed: %s", redactCloudflareLiveSecret(err, token))
	}
	if issued.CA != "letsencrypt-staging" || issued.DNSProvider != "cloudflare" || issued.Challenge != "dns-01" {
		t.Fatalf("unexpected managed certificate issuance metadata: CA=%q provider=%q challenge=%q", issued.CA, issued.DNSProvider, issued.Challenge)
	}
	if !containsCloudflareLiveString(issued.Domains, wildcardDomain) {
		t.Fatalf("issued certificate does not retain requested wildcard domain %q: %#v", wildcardDomain, issued.Domains)
	}
	leaf, err := certcrypto.ParsePEMCertificate(issued.CertificatePEM)
	if err != nil {
		t.Fatalf("parse issued staging certificate: %v", err)
	}
	if !containsCloudflareLiveString(leaf.DNSNames, wildcardDomain) {
		t.Fatalf("issued certificate SANs do not contain %q: %#v", wildcardDomain, leaf.DNSNames)
	}
	if err := assertCloudflareTXTRecordsAbsent(ctx, token, zone, challengeOwner); err != nil {
		t.Fatal(err)
	}
	assertCloudflareCredentialEncrypted(t, store, vault, issued.ID, token)

	renewed, err := service.Renew(ctx, issued.ID)
	if err != nil {
		t.Fatalf("Cloudflare wildcard staging renewal using the stored credential failed: %s", redactCloudflareLiveSecret(err, token))
	}
	if renewed.ID != issued.ID {
		t.Fatalf("renewal changed the managed certificate ID: before=%q after=%q", issued.ID, renewed.ID)
	}
	if renewed.FingerprintSHA256 == issued.FingerprintSHA256 {
		t.Fatal("renewal did not produce a new certificate fingerprint")
	}
	if !renewed.NotAfter.After(issued.NotAfter) {
		t.Fatalf("renewed certificate does not extend validity: before=%s after=%s", issued.NotAfter, renewed.NotAfter)
	}
	if err := assertCloudflareTXTRecordsAbsent(ctx, token, zone, challengeOwner); err != nil {
		t.Fatal(err)
	}
	assertCloudflareCredentialEncrypted(t, store, vault, renewed.ID, token)

	versions, err := store.ListManagedCertificateVersions(issued.ID)
	if err != nil {
		t.Fatalf("read managed certificate version history: %v", err)
	}
	foundPreviousVersion := false
	for _, version := range versions {
		if version.FingerprintSHA256 == issued.FingerprintSHA256 {
			foundPreviousVersion = true
			break
		}
	}
	if !foundPreviousVersion {
		t.Fatalf("renewal did not preserve the previous certificate in version history: %#v", versions)
	}

	t.Logf("Cloudflare live DNS-01 staging acceptance passed: wildcard=%s managed_certificate_id=%s versions=%d challenge_owner=%s (no TXT records remain)", wildcardDomain, issued.ID, len(versions), challengeOwner)
}

func assertCloudflareCredentialEncrypted(t *testing.T, store *storage.Store, vault *security.Vault, certificateID, token string) {
	t.Helper()
	stored, err := store.GetManagedCertificate(certificateID)
	if err != nil {
		t.Fatalf("read stored managed certificate: %v", err)
	}
	if len(stored.DNSCredentialEncrypted) == 0 {
		t.Fatal("Cloudflare DNS credential was not persisted in the Vault")
	}
	if bytes.Contains(stored.DNSCredentialEncrypted, []byte(token)) {
		t.Fatal("Cloudflare API token appears in the stored encrypted credential bytes")
	}
	plaintext, err := vault.Decrypt(dnsCredentialPurpose(certificateID), stored.DNSCredentialEncrypted)
	if err != nil {
		t.Fatalf("decrypt stored Cloudflare credential: %v", err)
	}
	if got := decodeDNSCredentials(plaintext)["apiToken"]; got != token {
		t.Fatal("stored Cloudflare credential cannot be reused for renewal")
	}
}

func assertCloudflareTXTRecordsAbsent(ctx context.Context, token, zone, recordOwner string) error {
	client := &http.Client{Timeout: 15 * time.Second}
	var zones []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := cloudflareGET(ctx, client, token, "/zones", url.Values{
		"name":     []string{zone},
		"per_page": []string{"50"},
	}, &zones); err != nil {
		return fmt.Errorf("look up Cloudflare zone for cleanup verification: %w", err)
	}
	zoneID := ""
	for _, item := range zones {
		if strings.EqualFold(item.Name, zone) {
			zoneID = item.ID
			break
		}
	}
	if zoneID == "" {
		return errors.New("Cloudflare cleanup verification could not find the configured zone")
	}

	var records []struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/dns_records"
	if err := cloudflareGET(ctx, client, token, path, url.Values{
		"type":     []string{"TXT"},
		"name":     []string{recordOwner},
		"per_page": []string{"100"},
	}, &records); err != nil {
		return fmt.Errorf("list Cloudflare challenge TXT records for cleanup verification: %w", err)
	}
	for _, record := range records {
		if strings.EqualFold(record.Type, "TXT") && strings.EqualFold(strings.TrimSuffix(record.Name, "."), recordOwner) {
			return fmt.Errorf("Cloudflare challenge TXT cleanup is incomplete; remove the record owner %s before retrying", recordOwner)
		}
	}
	return nil
}

func cloudflareGET(ctx context.Context, client *http.Client, token, path string, query url.Values, result any) error {
	endpoint := cloudflareAPIBaseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errors.New("create Cloudflare API request")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")

	response, err := client.Do(request)
	if err != nil {
		return errors.New("Cloudflare API request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Cloudflare API returned HTTP %d", response.StatusCode)
	}

	var payload struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return errors.New("decode Cloudflare API response")
	}
	if !payload.Success {
		return errors.New("Cloudflare API reported an unsuccessful response")
	}
	if err := json.Unmarshal(payload.Result, result); err != nil {
		return errors.New("decode Cloudflare API result")
	}
	return nil
}

func redactCloudflareLiveSecret(err error, secret string) string {
	if err == nil {
		return ""
	}
	return strings.ReplaceAll(err.Error(), secret, "[REDACTED]")
}

func containsCloudflareLiveString(values []string, expected string) bool {
	for _, value := range values {
		if strings.EqualFold(value, expected) {
			return true
		}
	}
	return false
}
