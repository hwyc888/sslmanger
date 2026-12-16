package acme

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsroute53 "github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/go-acme/lego/v5/challenge"
	legoroute53 "github.com/go-acme/lego/v5/providers/dns/route53"
)

func TestDigitalOceanDNSProviderPermissionProbeCreatesAndDeletesTXT(t *testing.T) {
	useDNSProviderTestZone(t)

	var creates, deletes int
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer digitalocean-test-token" {
			t.Errorf("unexpected DigitalOcean authorization header %q", request.Header.Get("Authorization"))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodPost && request.URL.Path == "/v2/domains/example.test/records":
			creates++
			var record struct {
				Type string `json:"type"`
				Name string `json:"name"`
				Data string `json:"data"`
				TTL  int    `json:"ttl"`
			}
			if err := json.NewDecoder(request.Body).Decode(&record); err != nil {
				t.Errorf("decode DigitalOcean TXT create request: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if record.Type != "TXT" || record.Name != "_acme-challenge.example.test." || record.Data == "" || record.TTL != 30 {
				t.Errorf("unexpected DigitalOcean TXT record: %#v", record)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"domain_record":{"id":1234567,"type":"TXT","name":"_acme-challenge","data":"test","ttl":30}}`)
		case request.Method == http.MethodDelete && request.URL.Path == "/v2/domains/example.test/records/1234567":
			deletes++
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected DigitalOcean API request %s %s", request.Method, request.URL.Path)
			http.NotFound(w, request)
		}
	}))
	defer api.Close()

	provider, err := newDigitalOceanDNS01Provider("digitalocean-test-token", api.URL)
	if err != nil {
		t.Fatal(err)
	}
	result, err := runDNSPermissionProbe(context.Background(), provider, "digitalocean", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !result.TXTRecordCreated || !result.TXTRecordRemoved || result.CleanupPending {
		t.Fatalf("unexpected DigitalOcean DNS permission result: %#v", result)
	}
	if result.TXTRecordName != "_acme-challenge.example.test" {
		t.Fatalf("TXT record owner = %q, want direct challenge owner", result.TXTRecordName)
	}
	if creates != 1 || deletes != 1 {
		t.Fatalf("expected one TXT create and delete; got creates=%d deletes=%d", creates, deletes)
	}
}

func TestDigitalOceanDNSProviderSurfacesCreateAndDeletePermissionErrors(t *testing.T) {
	for _, failure := range []string{"create", "delete"} {
		t.Run(failure, func(t *testing.T) {
			useDNSProviderTestZone(t)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.Header.Get("Authorization") != "Bearer digitalocean-test-token" {
					t.Errorf("DigitalOcean request did not use the configured API token")
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch {
				case request.Method == http.MethodPost && request.URL.Path == "/v2/domains/example.test/records":
					if failure == "create" {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"id":"forbidden","message":"access denied"}`)
						return
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"domain_record":{"id":1234567,"type":"TXT","name":"_acme-challenge","data":"test","ttl":30}}`)
				case request.Method == http.MethodDelete && request.URL.Path == "/v2/domains/example.test/records/1234567":
					if failure == "delete" {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"id":"forbidden","message":"access denied"}`)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected DigitalOcean API request %s %s", request.Method, request.URL.Path)
					http.NotFound(w, request)
				}
			}))
			defer api.Close()

			provider, err := newDigitalOceanDNS01Provider("digitalocean-test-token", api.URL)
			if err != nil {
				t.Fatal(err)
			}
			_, err = runDNSPermissionProbe(context.Background(), provider, "digitalocean", "example.test")
			if err == nil || !strings.Contains(err.Error(), "403") {
				t.Fatalf("expected DigitalOcean %s permission failure to surface as HTTP 403, got %v", failure, err)
			}
		})
	}
}

type route53TestCredentials struct{}

func (route53TestCredentials) Retrieve(context.Context) (aws.Credentials, error) {
	return aws.Credentials{AccessKeyID: "test-access-key", SecretAccessKey: "test-secret-key"}, nil
}

type route53ChangeRequest struct {
	ChangeBatch struct {
		Changes []struct {
			Action string `xml:"Action"`
			RecordSet struct {
				Name string `xml:"Name"`
				Type string `xml:"Type"`
				TTL  int    `xml:"TTL"`
				Records []struct {
					Value string `xml:"Value"`
				} `xml:"ResourceRecords>ResourceRecord"`
			} `xml:"ResourceRecordSet"`
		} `xml:"Changes>Change"`
	} `xml:"ChangeBatch"`
}

func newRoute53ContractProvider(t *testing.T, api *httptest.Server) challenge.Provider {
	t.Helper()
	client := awsroute53.NewFromConfig(aws.Config{
		Region:           "us-east-1",
		Credentials:      route53TestCredentials{},
		HTTPClient:       api.Client(),
		BaseEndpoint:     aws.String(api.URL),
		RetryMaxAttempts: 1,
	})
	provider, err := legoroute53.NewDNSProviderConfig(&legoroute53.Config{
		HostedZoneID:            "ZTEST123",
		TTL:                     30,
		WaitForRecordSetsChanged: false,
		Client:                  client,
	})
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func newRoute53ContractServer(t *testing.T, failure string) (*httptest.Server, *[]string) {
	t.Helper()
	var recordCreated bool
	var recordValue string
	actions := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if !strings.HasPrefix(request.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Errorf("Route 53 request was not SigV4 signed")
		}
		if request.URL.Path != "/2013-04-01/hostedzone/ZTEST123/rrset" {
			t.Errorf("unexpected Route 53 API path %s", request.URL.Path)
			http.NotFound(w, request)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		switch request.Method {
		case http.MethodGet:
			if request.URL.Query().Get("name") != "_acme-challenge.example.test." || request.URL.Query().Get("type") != "TXT" {
				t.Errorf("unexpected Route 53 record lookup query %s", request.URL.RawQuery)
			}
			if recordCreated {
				_, _ = fmt.Fprintf(w, `<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.example.test.</Name><Type>TXT</Type><TTL>30</TTL><ResourceRecords><ResourceRecord><Value>%s</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>100</MaxItems></ListResourceRecordSetsResponse>`, recordValue)
			} else {
				_, _ = io.WriteString(w, `<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets></ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>100</MaxItems></ListResourceRecordSetsResponse>`)
			}
		case http.MethodPost:
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Errorf("read Route 53 change request: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			var change route53ChangeRequest
			if err := xml.Unmarshal(body, &change); err != nil {
				t.Errorf("decode Route 53 change request: %v; body=%s", err, body)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if len(change.ChangeBatch.Changes) != 1 {
				t.Errorf("expected one Route 53 record change, got %#v", change.ChangeBatch.Changes)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			item := change.ChangeBatch.Changes[0]
			actions = append(actions, item.Action)
			if item.RecordSet.Name != "_acme-challenge.example.test." || item.RecordSet.Type != "TXT" || item.RecordSet.TTL != 30 || len(item.RecordSet.Records) != 1 {
				t.Errorf("unexpected Route 53 record set: %#v", item.RecordSet)
			}
			if failure == "create" && item.Action == "UPSERT" || failure == "delete" && item.Action == "DELETE" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `<ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not authorized</Message></Error><RequestId>request-test</RequestId></ErrorResponse>`)
				return
			}
			recordValue = item.RecordSet.Records[0].Value
			recordCreated = item.Action == "UPSERT"
			_, _ = io.WriteString(w, `<ChangeResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeInfo><Id>/change/C123456</Id><Status>PENDING</Status><SubmittedAt>2026-12-15T00:00:00.000Z</SubmittedAt></ChangeInfo></ChangeResourceRecordSetsResponse>`)
		default:
			t.Errorf("unexpected Route 53 method %s", request.Method)
			http.NotFound(w, request)
		}
	}))
	return server, &actions
}

func TestRoute53DNSProviderPermissionProbeCreatesAndDeletesTXT(t *testing.T) {
	server, actions := newRoute53ContractServer(t, "")
	defer server.Close()
	provider := newRoute53ContractProvider(t, server)

	if err := provider.Present(context.Background(), "example.test", "probe-token", "probe-token.thumbprint"); err != nil {
		t.Fatalf("Route 53 TXT create: %v", err)
	}
	if err := provider.CleanUp(context.Background(), "example.test", "probe-token", "probe-token.thumbprint"); err != nil {
		t.Fatalf("Route 53 TXT cleanup: %v", err)
	}
	if len(*actions) != 2 || (*actions)[0] != "UPSERT" || (*actions)[1] != "DELETE" {
		t.Fatalf("expected Route 53 UPSERT then DELETE, got %v", *actions)
	}
}

func TestRoute53DNSProviderSurfacesCreateAndDeletePermissionErrors(t *testing.T) {
	for _, failure := range []string{"create", "delete"} {
		t.Run(failure, func(t *testing.T) {
			server, _ := newRoute53ContractServer(t, failure)
			defer server.Close()
			provider := newRoute53ContractProvider(t, server)

			err := provider.Present(context.Background(), "example.test", "probe-token", "probe-token.thumbprint")
			if failure == "delete" && err == nil {
				err = provider.CleanUp(context.Background(), "example.test", "probe-token", "probe-token.thumbprint")
			}
			if err == nil || !strings.Contains(err.Error(), "AccessDenied") {
				t.Fatalf("expected Route 53 %s permission failure to surface as AccessDenied, got %v", failure, err)
			}
		})
	}
}
