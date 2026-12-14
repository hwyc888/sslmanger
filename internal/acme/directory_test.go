package acme

import (
	"net/netip"
	"testing"
)

func TestValidateDirectoryURLRequiresPublicHTTPS(t *testing.T) {
	for _, value := range []string{
		"http://acme.example.com/directory",
		"https://localhost/directory",
		"https://ca.local/directory",
		"https://127.0.0.1/directory",
		"https://10.0.0.1/directory",
		"https://[::1]/directory",
		"https://acme.example.com/directory?token=secret",
		"https://user:pass@acme.example.com/directory",
	} {
		if _, err := validateDirectoryURL(value); err == nil {
			t.Errorf("validateDirectoryURL(%q) should reject URL", value)
		}
	}
	if _, err := validateDirectoryURL("https://acme.example.com/acme/directory"); err != nil {
		t.Fatalf("valid public HTTPS directory rejected: %v", err)
	}
}

func TestIsPublicACMEAddress(t *testing.T) {
	for _, value := range []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.1.1", "100.64.0.1", "192.0.2.1", "198.18.0.1",
		"203.0.113.1", "224.0.0.1", "240.0.0.1",
		"::1", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1",
	} {
		if isPublicACMEAddress(netip.MustParseAddr(value)) {
			t.Errorf("%s must not be treated as a public ACME address", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !isPublicACMEAddress(netip.MustParseAddr(value)) {
			t.Errorf("%s should be treated as a public ACME address", value)
		}
	}
}
