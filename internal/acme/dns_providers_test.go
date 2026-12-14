package acme

import (
	"reflect"
	"testing"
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
