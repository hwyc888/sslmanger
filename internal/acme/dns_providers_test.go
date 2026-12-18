package acme

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"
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


func useDNSProviderTestZone(t *testing.T) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, request *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(request)
		for _, question := range request.Question {
			switch question.Qtype {
			case dns.TypeCNAME:
				if question.Name == "_acme-challenge.delegated.example.test." {
					response.Answer = append(response.Answer, &dns.CNAME{
						Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
						Target: "_acme-challenge.validation.example.net.",
					})
				}
			case dns.TypeSOA:
				switch question.Name {
				case "example.test.":
					response.Answer = append(response.Answer, &dns.SOA{
						Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
						Ns: "ns1.example.test.", Mbox: "hostmaster.example.test.",
						Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60,
					})
				case "validation.example.net.":
					response.Answer = append(response.Answer, &dns.SOA{
						Hdr: dns.RR_Header{Name: "validation.example.net.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
						Ns: "ns1.validation.example.net.", Mbox: "hostmaster.validation.example.net.",
						Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60,
					})
				default:
					response.Rcode = dns.RcodeNameError
				}
			}
		}
		_ = w.WriteMsg(response)
	})
	server := &dns.Server{PacketConn: packetConn, Handler: mux}
	go func() { _ = server.ActivateAndServe() }()
	previous := dns01.DefaultClient()
	dns01.SetDefaultClient(dns01.NewClient(&dns01.Options{
		RecursiveNameservers: []string{packetConn.LocalAddr().String()},
	}))
	t.Cleanup(func() {
		dns01.SetDefaultClient(previous)
		_ = server.Shutdown()
	})
}

type cnameRecordingDNSProvider struct {
	presentName string
	cleanupName string
}

func (p *cnameRecordingDNSProvider) Present(ctx context.Context, domainName, token, keyAuth string) error {
	p.presentName = dns01.GetChallengeInfo(ctx, domainName, keyAuth).EffectiveFQDN
	return nil
}

func (p *cnameRecordingDNSProvider) CleanUp(ctx context.Context, domainName, token, keyAuth string) error {
	p.cleanupName = dns01.GetChallengeInfo(ctx, domainName, keyAuth).EffectiveFQDN
	return nil
}

func TestDNSPermissionProbeReportsCNAMEDelegationTarget(t *testing.T) {
	useDNSProviderTestZone(t)
	provider := &cnameRecordingDNSProvider{}
	result, err := runDNSPermissionProbe(context.Background(), provider, "test", "delegated.example.test")
	if err != nil {
		t.Fatal(err)
	}
	const want = "_acme-challenge.validation.example.net."
	if result.TXTRecordName != strings.TrimSuffix(want, ".") {
		t.Fatalf("TXT record owner = %q, want %q", result.TXTRecordName, want)
	}
	if provider.presentName != want || provider.cleanupName != want {
		t.Fatalf("DNS provider did not use the CNAME target: present=%q cleanup=%q", provider.presentName, provider.cleanupName)
	}
	if !result.TXTRecordCreated || !result.TXTRecordRemoved || result.CleanupPending {
		t.Fatalf("unexpected CNAME DNS permission result: %#v", result)
	}
}

func TestCloudflareDNSProviderPermissionProbeCreatesAndDeletesTXT(t *testing.T) {
	useDNSProviderTestZone(t)
	var zoneLookups, creates, deletes int
	var createdRecordContent string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if got := request.Header.Get("Authorization"); got != "Bearer cloudflare-test-token" {
			t.Errorf("unexpected Cloudflare authorization header %q", got)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/zones":
			zoneLookups++
			if request.URL.Query().Get("name") != "example.test" || request.URL.Query().Get("per_page") != "50" {
				t.Errorf("unexpected Cloudflare zone query: %s", request.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone-test-id","name":"example.test"}]}`))
		case request.Method == http.MethodPost && request.URL.Path == "/zones/zone-test-id/dns_records":
			creates++
			var record struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Content string `json:"content"`
				TTL     int    `json:"ttl"`
			}
			if err := json.NewDecoder(request.Body).Decode(&record); err != nil {
				t.Errorf("decode Cloudflare TXT create request: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if record.Type != "TXT" || record.Name != "_acme-challenge.example.test" || record.TTL != 120 {
				t.Errorf("unexpected Cloudflare TXT record: %#v", record)
			}
			if len(record.Content) != 45 || !strings.HasPrefix(record.Content, `"`) || !strings.HasSuffix(record.Content, `"`) {
				t.Errorf("unexpected ACME TXT content %q", record.Content)
			}
			createdRecordContent = record.Content
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"record-test-id"}}`))
		case request.Method == http.MethodDelete && request.URL.Path == "/zones/zone-test-id/dns_records/record-test-id":
			deletes++
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"record-test-id"}}`))
		default:
			t.Errorf("unexpected Cloudflare API request %s %s", request.Method, request.URL.Path)
			http.NotFound(w, request)
		}
	}))
	defer api.Close()

	provider, err := newCloudflareDNS01Provider("cloudflare-test-token", api.URL)
	if err != nil {
		t.Fatal(err)
	}
	result, err := runDNSPermissionProbe(context.Background(), provider, "cloudflare", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !result.TXTRecordCreated || !result.TXTRecordRemoved || result.CleanupPending {
		t.Fatalf("unexpected Cloudflare DNS permission result: %#v", result)
	}
	if zoneLookups != 1 || creates != 1 || deletes != 1 {
		t.Fatalf("expected one zone lookup, TXT create, and TXT delete; got zones=%d creates=%d deletes=%d", zoneLookups, creates, deletes)
	}
	if createdRecordContent == "" {
		t.Fatal("Cloudflare TXT record content was not captured")
	}
}

func TestCloudflareDNSProviderSurfacesCreateAndDeletePermissionErrors(t *testing.T) {
	for _, failure := range []string{"create", "delete"} {
		t.Run(failure, func(t *testing.T) {
			useDNSProviderTestZone(t)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.Header.Get("Authorization") != "Bearer cloudflare-test-token" {
					t.Errorf("Cloudflare request did not use the configured API token")
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch {
				case request.Method == http.MethodGet && request.URL.Path == "/zones":
					_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone-test-id","name":"example.test"}]}`))
				case request.Method == http.MethodPost && request.URL.Path == "/zones/zone-test-id/dns_records":
					if failure == "create" {
						w.WriteHeader(http.StatusForbidden)
						_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"permission denied"}]}`))
						return
					}
					_, _ = w.Write([]byte(`{"success":true,"result":{"id":"record-test-id"}}`))
				case request.Method == http.MethodDelete && request.URL.Path == "/zones/zone-test-id/dns_records/record-test-id":
					if failure == "delete" {
						w.WriteHeader(http.StatusForbidden)
						_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"permission denied"}]}`))
						return
					}
					_, _ = w.Write([]byte(`{"success":true,"result":{"id":"record-test-id"}}`))
				default:
					t.Errorf("unexpected Cloudflare API request %s %s", request.Method, request.URL.Path)
					http.NotFound(w, request)
				}
			}))
			defer api.Close()

			provider, err := newCloudflareDNS01Provider("cloudflare-test-token", api.URL)
			if err != nil {
				t.Fatal(err)
			}
			err = provider.Present(context.Background(), "example.test", "probe-token", "probe-token.thumbprint")
			if failure == "delete" && err == nil {
				err = provider.CleanUp(context.Background(), "example.test", "probe-token", "probe-token.thumbprint")
			}
			if err == nil || !strings.Contains(err.Error(), "403") {
				t.Fatalf("expected Cloudflare %s permission failure to surface as HTTP 403, got %v", failure, err)
			}
		})
	}
}
