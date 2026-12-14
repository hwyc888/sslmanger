package acme

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/go-acme/lego/v5/challenge"
)

func TestNormalizeDNSProvider(t *testing.T) {
	for input, expected := range map[string]string{
		"cloudflare": "cloudflare",
		"AliDNS": "alidns",
		"aliyun": "alidns",
		"DNSPod": "tencentcloud",
		"aws-route53": "route53",
		"DigitalOcean": "digitalocean",
		"unknown": "",
	} {
		if got := normalizeDNSProvider(input); got != expected {
			t.Errorf("normalizeDNSProvider(%q)=%q, want %q", input, got, expected)
		}
	}
}

func TestDecodeDNSCredentialsSupportsLegacyCloudflareToken(t *testing.T) {
	legacy := decodeDNSCredentials([]byte("legacy-cloudflare-token"))
	if !reflect.DeepEqual(legacy, map[string]string{"apiToken": "legacy-cloudflare-token"}) {
		t.Fatalf("legacy credentials were not preserved: %#v", legacy)
	}
	current := decodeDNSCredentials([]byte(`{"accessKeyId":"test-id","accessKeySecret":"test-secret"}`))
	if !reflect.DeepEqual(current, map[string]string{"accessKeyId": "test-id", "accessKeySecret": "test-secret"}) {
		t.Fatalf("structured credentials were not decoded: %#v", current)
	}
	if got := decodeDNSCredentials(nil); len(got) != 0 {
		t.Fatalf("empty credentials should remain empty: %#v", got)
	}
}

func TestNewDNS01ProviderValidatesRequiredCredentials(t *testing.T) {
	cases := []struct {
		name string
		credentials map[string]string
	}{
		{"cloudflare", nil},
		{"alidns", map[string]string{"accessKeyId": "id"}},
		{"tencentcloud", map[string]string{"secretId": "id"}},
		{"route53", map[string]string{"accessKeyId": "id", "secretAccessKey": "secret"}},
		{"digitalocean", nil},
		{"unknown", map[string]string{"token": "value"}},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			if _, err := newDNS01Provider(item.name, item.credentials); err == nil {
				t.Fatal("expected missing or unsupported credentials to fail")
			}
		})
	}
}

func TestNewDNS01ProviderConstructsSupportedProviders(t *testing.T) {
	cases := []struct {
		name string
		credentials map[string]string
	}{
		{"cloudflare", map[string]string{"apiToken": "test-token"}},
		{"alidns", map[string]string{"accessKeyId": "test-id", "accessKeySecret": "test-secret"}},
		{"tencentcloud", map[string]string{"secretId": "test-id", "secretKey": "test-secret"}},
		{"route53", map[string]string{"accessKeyId": "test-id", "secretAccessKey": "test-secret", "region": "us-east-1"}},
		{"digitalocean", map[string]string{"authToken": "test-token"}},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			if _, err := newDNS01Provider(item.name, item.credentials); err != nil {
				t.Fatalf("provider configuration failed: %v", err)
			}
		})
	}
}

type fakeDNSChallengeProvider struct {
	presentErr error
	cleanupErr error
	presentCalls int
	cleanupCalls int
	domain string
	token string
	keyAuth string
}

func (p *fakeDNSChallengeProvider) Present(_ context.Context, domain, token, keyAuth string) error {
	p.presentCalls++
	p.domain, p.token, p.keyAuth = domain, token, keyAuth
	return p.presentErr
}

func (p *fakeDNSChallengeProvider) CleanUp(_ context.Context, domain, token, keyAuth string) error {
	p.cleanupCalls++
	if p.domain != domain || p.token != token || p.keyAuth != keyAuth {
		return errors.New("cleanup did not target the created probe record")
	}
	return p.cleanupErr
}

var _ challenge.Provider = (*fakeDNSChallengeProvider)(nil)

func TestRunDNSPermissionProbeCreatesAndRemovesTemporaryRecord(t *testing.T) {
	provider := &fakeDNSChallengeProvider{}
	result, err := runDNSPermissionProbe(context.Background(), provider, "cloudflare", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if provider.presentCalls != 1 || provider.cleanupCalls != 1 {
		t.Fatalf("expected one create and one cleanup, got present=%d cleanup=%d", provider.presentCalls, provider.cleanupCalls)
	}
	if !result.TXTRecordCreated || !result.TXTRecordRemoved || result.Provider != "cloudflare" || result.Domain != "example.com" {
		t.Fatalf("unexpected DNS permission test result: %#v", result)
	}
	if provider.token == "" || provider.keyAuth == "" {
		t.Fatal("temporary DNS challenge values must be generated")
	}
}

func TestRunDNSPermissionProbeAttemptsCleanupAfterCreateFailure(t *testing.T) {
	provider := &fakeDNSChallengeProvider{presentErr: errors.New("permission denied")}
	result, err := runDNSPermissionProbe(context.Background(), provider, "alidns", "example.com")
	if err == nil {
		t.Fatal("expected DNS record creation failure")
	}
	if provider.presentCalls != 1 || provider.cleanupCalls != 1 {
		t.Fatalf("expected cleanup after failed create, got present=%d cleanup=%d", provider.presentCalls, provider.cleanupCalls)
	}
	if result.TXTRecordCreated || !result.TXTRecordRemoved {
		t.Fatalf("unexpected result after failed create: %#v", result)
	}
}

func TestRunDNSPermissionProbeReportsCleanupFailure(t *testing.T) {
	provider := &fakeDNSChallengeProvider{cleanupErr: errors.New("delete permission denied")}
	result, err := runDNSPermissionProbe(context.Background(), provider, "route53", "example.com")
	if err == nil {
		t.Fatal("expected cleanup failure")
	}
	if !result.TXTRecordCreated || result.TXTRecordRemoved || !result.CleanupPending {
		t.Fatalf("cleanup failure must report a created but uncleared record: %#v", result)
	}
}

func TestTestDNSProviderRejectsWildcardAndUnknownProvider(t *testing.T) {
	if _, err := TestDNSProvider(context.Background(), "cloudflare", "*.example.com", map[string]string{"apiToken":"test"}); err == nil {
		t.Fatal("wildcard probe domain must be rejected")
	}
	if _, err := TestDNSProvider(context.Background(), "unknown", "example.com", map[string]string{"token":"test"}); err == nil {
		t.Fatal("unknown DNS provider must be rejected")
	}
	if _, err := TestDNSProvider(context.Background(), "cloudflare", "192.0.2.1", map[string]string{"apiToken":"test"}); err == nil {
		t.Fatal("IP addresses must not be accepted as DNS test zones")
	}
}
