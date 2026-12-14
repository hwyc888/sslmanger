package acme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type DirectoryInfo struct {
	DirectoryURL string `json:"directoryUrl"`
	ExternalAccountRequired bool `json:"externalAccountRequired"`
}

type acmeDirectoryDocument struct {
	NewNonce string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder string `json:"newOrder"`
	Meta struct {
		ExternalAccountRequired bool `json:"externalAccountRequired"`
	} `json:"meta"`
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2002::/16"),
}

func isPublicACMEAddress(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	if addr.Is6() && !netip.MustParsePrefix("2000::/3").Contains(addr) {
		return false
	}
	return true
}

func validateDirectoryURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return nil, errors.New("ACME directory URL must contain between 1 and 2048 characters")
	}
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("ACME directory URL must be an HTTPS URL without credentials, query, or fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".lan") {
		return nil, errors.New("private and local ACME directory hosts are not allowed")
	}
	if ip, err := netip.ParseAddr(host); err == nil && !isPublicACMEAddress(ip) {
		return nil, errors.New("ACME directory IP address must be publicly routable")
	}
	if parsed.Port() != "" {
		if _, err := net.LookupPort("tcp", parsed.Port()); err != nil {
			return nil, errors.New("ACME directory URL has an invalid port")
		}
	}
	return parsed, nil
}

// NewDirectoryHTTPClient prevents custom ACME directory requests from reaching
// private, loopback, link-local, or reserved IP ranges, including after DNS changes.
func NewDirectoryHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
				if !isPublicACMEAddress(ip) {
					return nil, errors.New("custom ACME directory resolved to a non-public address")
				}
				return (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("resolve ACME directory host: %w", err)
			}
			var lastErr error
			for _, ip := range ips {
				if !isPublicACMEAddress(ip) {
					continue
				}
				conn, dialErr := (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("custom ACME directory host has no publicly routable address")
		},
		TLSHandshakeTimeout: 15 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("ACME directory redirects must use HTTPS without credentials")
			}
			if len(via) >= 5 {
				return errors.New("too many ACME directory redirects")
			}
			return nil
		},
	}
}

// CheckDirectory fetches and validates an ACME directory before it is saved.
func CheckDirectory(ctx context.Context, raw string) (DirectoryInfo, error) {
	parsed, err := validateDirectoryURL(raw)
	if err != nil {
		return DirectoryInfo{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return DirectoryInfo{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := NewDirectoryHTTPClient().Do(request)
	if err != nil {
		return DirectoryInfo{}, fmt.Errorf("connect to ACME directory: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return DirectoryInfo{}, fmt.Errorf("ACME directory returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1024*1024+1))
	if err != nil {
		return DirectoryInfo{}, err
	}
	if len(body) > 1024*1024 {
		return DirectoryInfo{}, errors.New("ACME directory response exceeds 1 MiB")
	}
	var directory acmeDirectoryDocument
	if err = json.Unmarshal(body, &directory); err != nil {
		return DirectoryInfo{}, fmt.Errorf("decode ACME directory response: %w", err)
	}
	if directory.NewNonce == "" || directory.NewAccount == "" || directory.NewOrder == "" {
		return DirectoryInfo{}, errors.New("URL did not return a valid ACME directory (newNonce, newAccount, and newOrder are required)")
	}
	for _, endpoint := range []string{directory.NewNonce, directory.NewAccount, directory.NewOrder} {
		u, parseErr := url.Parse(endpoint)
		if parseErr != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return DirectoryInfo{}, errors.New("ACME directory contains a non-HTTPS or invalid endpoint")
		}
	}
	return DirectoryInfo{DirectoryURL: parsed.String(), ExternalAccountRequired: directory.Meta.ExternalAccountRequired}, nil
}
