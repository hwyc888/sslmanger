package acme

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/providers/dns/alidns"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"
	"github.com/go-acme/lego/v5/providers/dns/digitalocean"
	"github.com/go-acme/lego/v5/providers/dns/route53"
	"github.com/go-acme/lego/v5/providers/dns/tencentcloud"
)

func normalizeDNSProvider(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "cloudflare":
		return "cloudflare"
	case "alidns", "aliyun", "alibaba-cloud":
		return "alidns"
	case "tencentcloud", "dnspod", "tencent-cloud":
		return "tencentcloud"
	case "route53", "aws-route53":
		return "route53"
	case "digitalocean", "digital-ocean":
		return "digitalocean"
	default:
		return ""
	}
}

// decodeDNSCredentials accepts both the structured credential format and the
// legacy plaintext Cloudflare token encrypted by earlier SSLGuard releases.
func decodeDNSCredentials(data []byte) map[string]string {
	credentials := map[string]string{}
	if json.Unmarshal(data, &credentials) == nil && len(credentials) > 0 {
		return credentials
	}
	if len(data) > 0 {
		return map[string]string{"apiToken": string(data)}
	}
	return credentials
}

func newDNS01Provider(name string, credentials map[string]string) (challenge.Provider, error) {
	switch normalizeDNSProvider(name) {
	case "cloudflare":
		return newCloudflareDNS01Provider(credentials["apiToken"], "")

	case "alidns":
		if credentials["accessKeyId"] == "" || credentials["accessKeySecret"] == "" {
			return nil, errors.New("AliDNS AccessKey ID and AccessKey Secret are required")
		}
		config := alidns.NewDefaultConfig()
		config.APIKey = credentials["accessKeyId"]
		config.SecretKey = credentials["accessKeySecret"]
		config.SecurityToken = credentials["securityToken"]
		config.RegionID = credentials["regionId"]
		provider, err := alidns.NewDNSProviderConfig(config)
		if err != nil {
			return nil, errors.New("configure AliDNS provider; verify the credentials and region")
		}
		return provider, nil

	case "tencentcloud":
		if credentials["secretId"] == "" || credentials["secretKey"] == "" {
			return nil, errors.New("Tencent Cloud SecretId and SecretKey are required")
		}
		config := tencentcloud.NewDefaultConfig()
		config.SecretID = credentials["secretId"]
		config.SecretKey = credentials["secretKey"]
		config.SessionToken = credentials["sessionToken"]
		config.Region = credentials["region"]
		provider, err := tencentcloud.NewDNSProviderConfig(config)
		if err != nil {
			return nil, errors.New("configure Tencent Cloud DNSPod provider; verify the credentials and region")
		}
		return provider, nil

	case "route53":
		if credentials["accessKeyId"] == "" || credentials["secretAccessKey"] == "" || credentials["region"] == "" {
			return nil, errors.New("AWS Access Key ID, Secret Access Key, and Region are required")
		}
		config := route53.NewDefaultConfig()
		config.AccessKeyID = credentials["accessKeyId"]
		config.SecretAccessKey = credentials["secretAccessKey"]
		config.SessionToken = credentials["sessionToken"]
		config.Region = credentials["region"]
		config.HostedZoneID = credentials["hostedZoneId"]
		config.AssumeRoleArn = credentials["assumeRoleArn"]
		provider, err := route53.NewDNSProviderConfig(config)
		if err != nil {
			return nil, errors.New("configure AWS Route 53 provider; verify the credentials, region, and hosted zone")
		}
		return provider, nil

	case "digitalocean":
		return newDigitalOceanDNS01Provider(credentials["authToken"], "")

	default:
		return nil, errors.New("unsupported DNS-01 provider; choose Cloudflare, AliDNS, Tencent Cloud DNSPod, AWS Route 53, or DigitalOcean")
	}
}

type DNSPermissionTestResult struct {
	Provider        string `json:"provider"`
	Domain          string `json:"domain"`
	TXTRecordName   string `json:"txtRecordName"`
	TXTRecordCreated bool  `json:"txtRecordCreated"`
	TXTRecordRemoved bool  `json:"txtRecordRemoved"`
	CleanupPending   bool  `json:"cleanupPending"`
}

// TestDNSProvider creates and removes a temporary ACME DNS-01 TXT record.
// The supplied credentials are used only for this operation and are never persisted.
func TestDNSProvider(ctx context.Context, name, domainName string, credentials map[string]string) (DNSPermissionTestResult, error) {
	providerName := normalizeDNSProvider(name)
	if providerName == "" {
		return DNSPermissionTestResult{}, errors.New("unsupported DNS-01 provider")
	}
	domains, err := normalizeDomains([]string{domainName})
	if err != nil || len(domains) != 1 || strings.HasPrefix(domains[0], "*.") || net.ParseIP(domains[0]) != nil {
		return DNSPermissionTestResult{}, errors.New("enter a valid DNS hostname, not an IP address or wildcard")
	}
	provider, err := newDNS01Provider(providerName, credentials)
	if err != nil {
		return DNSPermissionTestResult{}, err
	}
	return runDNSPermissionProbe(ctx, provider, providerName, domains[0])
}

func runDNSPermissionProbe(ctx context.Context, provider challenge.Provider, providerName, domainName string) (DNSPermissionTestResult, error) {
	token, err := randomDNSProbeValue()
	if err != nil {
		return DNSPermissionTestResult{}, err
	}
	keyAuthSuffix, err := randomDNSProbeValue()
	if err != nil {
		return DNSPermissionTestResult{}, err
	}
	keyAuth := token + "." + keyAuthSuffix

	challengeInfo := dns01.GetChallengeInfo(ctx, domainName, keyAuth)
	result := DNSPermissionTestResult{
		Provider: providerName, Domain: domainName,
		TXTRecordName: strings.TrimSuffix(challengeInfo.EffectiveFQDN, "."),
	}
	presentErr := provider.Present(ctx, domainName, token, keyAuth)
	result.TXTRecordCreated = presentErr == nil

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cleanupErr := provider.CleanUp(cleanupCtx, domainName, token, keyAuth)
	result.TXTRecordRemoved = cleanupErr == nil
	result.CleanupPending = cleanupErr != nil

	if presentErr != nil {
		if cleanupErr != nil {
			return result, fmt.Errorf("DNS TXT record creation failed: %v; cleanup also failed: %w", presentErr, cleanupErr)
		}
		return result, fmt.Errorf("DNS TXT record creation failed: %w", presentErr)
	}
	if cleanupErr != nil {
		return result, fmt.Errorf("DNS TXT record cleanup failed: %w", cleanupErr)
	}
	return result, nil
}

func randomDNSProbeValue() (string, error) {
	value := make([]byte, 24)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate DNS permission test value: %w", err)
	}
	return hex.EncodeToString(value), nil
}


// newCloudflareDNS01Provider builds the production Cloudflare adapter. baseURL
// is empty in production and is supplied only by the API-contract tests.
func newCloudflareDNS01Provider(token, baseURL string) (challenge.Provider, error) {
	if token == "" {
		return nil, errors.New("Cloudflare API token is required")
	}
	config := cloudflare.NewDefaultConfig()
	config.AuthToken = token
	config.BaseURL = baseURL
	provider, err := cloudflare.NewDNSProviderConfig(config)
	if err != nil {
		return nil, errors.New("configure Cloudflare DNS provider")
	}
	return provider, nil
}


// newDigitalOceanDNS01Provider keeps the production API endpoint unchanged;
// baseURL is supplied only by the local API-contract tests.
func newDigitalOceanDNS01Provider(token, baseURL string) (challenge.Provider, error) {
	if token == "" {
		return nil, errors.New("DigitalOcean API token is required")
	}
	config := digitalocean.NewDefaultConfig()
	config.AuthToken = token
	config.BaseURL = baseURL
	provider, err := digitalocean.NewDNSProviderConfig(config)
	if err != nil {
		return nil, errors.New("configure DigitalOcean DNS provider")
	}
	return provider, nil
}
