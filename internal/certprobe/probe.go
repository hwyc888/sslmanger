package certprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
)

type Result struct{ Certificate domain.Certificate }

func Probe(ctx context.Context, host string, port int, sni string, allowPrivate bool) (Result, error) {
	var out Result
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return out, fmt.Errorf("DNS lookup failed: %w", err)
	}
	if len(ips) == 0 {
		return out, fmt.Errorf("no IP addresses found")
	}
	for _, item := range ips {
		if !allowPrivate && isNonPublic(item.IP) {
			return out, fmt.Errorf("refusing to probe non-public address %s; enable private probes explicitly for trusted internal networks", item.IP)
		}
	}
	var conn net.Conn
	var state tls.ConnectionState
	var lastErr error
	for _, item := range ips {
		dialer := net.Dialer{Timeout: 5 * time.Second}
		address := net.JoinHostPort(item.IP.String(), strconv.Itoa(port))
		raw, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			lastErr = err
			continue
		}
		// Verification is intentionally deferred so expired or misconfigured public certificates can still be inspected.
		tlsConn := tls.Client(raw, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			raw.Close()
			lastErr = err
			continue
		}
		conn = tlsConn
		state = tlsConn.ConnectionState()
		break
	}
	if conn == nil {
		return out, fmt.Errorf("TLS connection failed: %w", lastErr)
	}
	defer conn.Close()
	if len(state.PeerCertificates) == 0 {
		return out, fmt.Errorf("server did not present a certificate")
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	cert := domain.Certificate{DomainID: "", Hostname: host, Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(), SerialNumber: leaf.SerialNumber.Text(16), FingerprintSHA256: hex.EncodeToString(sum[:]), DNSNames: append([]string(nil), leaf.DNSNames...), NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(), ChainLength: len(state.PeerCertificates), DiscoveredAt: time.Now().UTC()}
	cert.ID, err = security.NewID()
	if err != nil {
		return out, err
	}
	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	_, verifyErr := leaf.Verify(x509.VerifyOptions{DNSName: sni, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	cert.ChainValid = verifyErr == nil
	if verifyErr != nil {
		cert.ChainError = verifyErr.Error()
	}
	out.Certificate = cert
	return out, nil
}

func isNonPublic(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	reserved := []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32"}
	for _, value := range reserved {
		prefix, err := netip.ParsePrefix(value)
		if err == nil && prefix.Contains(addr) {
			return true
		}
	}
	return false
}
