package acme

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

type dnsAPIEndpointTransport struct {
	target *url.URL
	base   http.RoundTripper
}

func (transport dnsAPIEndpointTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	target := *request.URL
	target.Scheme = transport.target.Scheme
	target.Host = transport.target.Host
	clone.URL = &target
	if request.Host != "" {
		clone.Host = request.Host
	} else {
		clone.Host = request.URL.Host
	}
	return transport.base.RoundTrip(clone)
}

func newTencentCloudContractProvider(t *testing.T, api *httptest.Server) challenge.Provider {
	t.Helper()
	target, err := url.Parse(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	previous := common.DefaultHttpClient
	common.DefaultHttpClient = &http.Client{
		Timeout: 5 * time.Second,
		Transport: dnsAPIEndpointTransport{
			target: target,
			base:   &http.Transport{},
		},
	}
	provider, providerErr := newDNS01Provider("tencentcloud", map[string]string{
		"secretId":  "tencent-test-secret-id",
		"secretKey": "tencent-test-secret-key",
		"region":    "ap-guangzhou",
	})
	common.DefaultHttpClient = previous
	if providerErr != nil {
		t.Fatal(providerErr)
	}
	return provider
}

func newTencentCloudContractServer(t *testing.T, failure string) (*httptest.Server, map[string]int) {
	t.Helper()
	counts := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		action := request.Header.Get("X-TC-Action")
		counts[action]++
		if request.Header.Get("X-TC-Version") != "2021-03-23" {
			t.Errorf("unexpected Tencent DNSPod API version %q", request.Header.Get("X-TC-Version"))
		}
		if !strings.HasPrefix(request.Header.Get("Authorization"), "TC3-HMAC-SHA256 Credential=tencent-test-secret-id/") {
			t.Errorf("Tencent DNSPod request was not signed with the configured SecretId")
		}
		if request.Header.Get("X-TC-Region") != "ap-guangzhou" {
			t.Errorf("unexpected Tencent Cloud region %q", request.Header.Get("X-TC-Region"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch action {
		case "DescribeDomainList":
			_, _ = w.Write([]byte(`{"Response":{"DomainCountInfo":{"AllTotal":1},"DomainList":[{"Name":"example.test","Punycode":"example.test","DomainId":12345}],"RequestId":"request-test"}}`))
		case "CreateRecord":
			var record struct {
				Domain     string  `json:"Domain"`
				DomainID   uint64  `json:"DomainId"`
				SubDomain  string  `json:"SubDomain"`
				RecordType string  `json:"RecordType"`
				RecordLine string  `json:"RecordLine"`
				Value      string  `json:"Value"`
				TTL        uint64  `json:"TTL"`
			}
			if err := json.NewDecoder(request.Body).Decode(&record); err != nil {
				t.Errorf("decode Tencent CreateRecord request: %v", err)
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			if record.Domain != "example.test" || record.DomainID != 12345 ||
				record.SubDomain != "_acme-challenge" || record.RecordType != "TXT" ||
				record.RecordLine == "" || record.Value == "" || record.TTL != 600 {
				t.Errorf("unexpected Tencent DNSPod TXT create request: %#v", record)
			}
			if failure == "create" {
				_, _ = w.Write([]byte(`{"Response":{"Error":{"Code":"UnauthorizedOperation","Message":"permission denied"},"RequestId":"request-test"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"Response":{"RecordId":67890,"RequestId":"request-test"}}`))
		case "DescribeRecordList":
			if failure == "create" {
				_, _ = w.Write([]byte(`{"Response":{"RecordList":[],"RequestId":"request-test"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"Response":{"RecordList":[{"RecordId":67890,"Name":"_acme-challenge","Type":"TXT","Value":"test"}],"RequestId":"request-test"}}`))
		case "DeleteRecord":
			var record struct {
				DomainID uint64 `json:"DomainId"`
				RecordID uint64 `json:"RecordId"`
			}
			if err := json.NewDecoder(request.Body).Decode(&record); err != nil {
				t.Errorf("decode Tencent DeleteRecord request: %v", err)
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			if record.DomainID != 12345 || record.RecordID != 67890 {
				t.Errorf("unexpected Tencent DNSPod delete request: %#v", record)
			}
			if failure == "delete" {
				_, _ = w.Write([]byte(`{"Response":{"Error":{"Code":"UnauthorizedOperation","Message":"permission denied"},"RequestId":"request-test"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"Response":{"RequestId":"request-test"}}`))
		default:
			t.Errorf("unexpected Tencent DNSPod API action %q", action)
			http.Error(w, "unexpected API action", http.StatusNotFound)
		}
	}))
	return server, counts
}

func TestTencentCloudDNSProviderPermissionProbeCreatesAndDeletesTXT(t *testing.T) {
	useDNSProviderTestZone(t)
	api, counts := newTencentCloudContractServer(t, "")
	defer api.Close()
	provider := newTencentCloudContractProvider(t, api)

	result, err := runDNSPermissionProbe(context.Background(), provider, "tencentcloud", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !result.TXTRecordCreated || !result.TXTRecordRemoved || result.CleanupPending {
		t.Fatalf("unexpected Tencent Cloud DNS permission result: %#v", result)
	}
	if counts["DescribeDomainList"] != 2 || counts["CreateRecord"] != 1 ||
		counts["DescribeRecordList"] != 1 || counts["DeleteRecord"] != 1 {
		t.Fatalf("unexpected Tencent DNSPod API call counts: %#v", counts)
	}
}

func TestTencentCloudDNSProviderSurfacesCreateAndDeletePermissionErrors(t *testing.T) {
	for _, failure := range []string{"create", "delete"} {
		t.Run(failure, func(t *testing.T) {
			useDNSProviderTestZone(t)
			api, counts := newTencentCloudContractServer(t, failure)
			defer api.Close()
			provider := newTencentCloudContractProvider(t, api)

			result, err := runDNSPermissionProbe(context.Background(), provider, "tencentcloud", "example.test")
			if err == nil || !strings.Contains(err.Error(), "UnauthorizedOperation") {
				t.Fatalf("expected Tencent Cloud %s permission failure to surface, result=%#v err=%v", failure, result, err)
			}
			if failure == "create" && result.CleanupPending {
				t.Fatalf("create permission failure should not leave a TXT record: %#v", result)
			}
			if failure == "delete" && !result.CleanupPending {
				t.Fatalf("delete permission failure should report pending cleanup: %#v", result)
			}
			if counts["CreateRecord"] != 1 {
				t.Fatalf("expected one CreateRecord request, got %#v", counts)
			}
			if failure == "create" && counts["DeleteRecord"] != 0 {
				t.Fatalf("create failure must not attempt deletion of a record that was never created: %#v", counts)
			}
			if failure == "delete" && counts["DeleteRecord"] != 1 {
				t.Fatalf("delete failure should attempt one cleanup request: %#v", counts)
			}
		})
	}
}

func TestDNSAPIEndpointTransportRewritesOnlyTheDestination(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/dns-api" || request.URL.Query().Get("action") != "probe" {
			t.Errorf("unexpected rewritten request URL %s", request.URL.String())
		}
		if request.Host != "dns.example.test" {
			t.Errorf("original signed Host header was not preserved: %q", request.Host)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://dns.example.test/dns-api?action=probe", nil)
	request.Host = "dns.example.test"
	response, err := (dnsAPIEndpointTransport{target: targetURL, base: &http.Transport{}}).RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("rewritten response status=%d, want %d", response.StatusCode, http.StatusNoContent)
	}
}
