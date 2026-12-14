package acme

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/go-acme/lego/v5/challenge"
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
		token := credentials["apiToken"]
		if token == "" {
			return nil, errors.New("Cloudflare API token is required")
		}
		config := cloudflare.NewDefaultConfig()
		config.AuthToken = token
		provider, err := cloudflare.NewDNSProviderConfig(config)
		if err != nil {
			return nil, errors.New("configure Cloudflare DNS provider")
		}
		return provider, nil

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
		if credentials["authToken"] == "" {
			return nil, errors.New("DigitalOcean API token is required")
		}
		config := digitalocean.NewDefaultConfig()
		config.AuthToken = credentials["authToken"]
		provider, err := digitalocean.NewDNSProviderConfig(config)
		if err != nil {
			return nil, errors.New("configure DigitalOcean DNS provider")
		}
		return provider, nil

	default:
		return nil, errors.New("unsupported DNS-01 provider; choose Cloudflare, AliDNS, Tencent Cloud DNSPod, AWS Route 53, or DigitalOcean")
	}
}
