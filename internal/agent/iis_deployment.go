package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"software.sslmate.com/src/go-pkcs12"
)

type iisDeploymentCommand struct {
	SiteName string
	ServerName string
	HTTPSPort int
	PFX []byte
	Password string
}

type iisDeploymentSnapshot struct {
	SiteName string `json:"siteName"`
	ServerName string `json:"serverName"`
	HTTPSPort int `json:"httpsPort"`
	BindingInformation string `json:"bindingInformation"`
	PreviousCertificateHash string `json:"previousCertificateHash"`
	PreviousCertificateStore string `json:"previousCertificateStore"`
	PreviousSSLFlags int `json:"previousSslFlags"`
	PreviousHadCertificate bool `json:"previousHadCertificate"`
	Thumbprint string `json:"thumbprint"`
}

type iisDeploymentOps struct {
	deploy func(context.Context, iisDeploymentCommand) (iisDeploymentSnapshot, error)
	rollback func(context.Context, iisDeploymentSnapshot) error
	verify func(context.Context, string, string, int, string) error
}

type iisDeploymentResult struct {
	SiteName string `json:"siteName"`
	ServerName string `json:"serverName"`
	HTTPSPort int `json:"httpsPort"`
	Thumbprint string `json:"thumbprint"`
	CertificateFingerprintSHA256 string `json:"certificateFingerprintSha256"`
	BindingInformation string `json:"bindingInformation"`
	TLSVerified bool `json:"tlsVerified"`
	VerifiedAddress string `json:"verifiedAddress"`
	VerifiedPort int `json:"verifiedPort"`
	DeployedAt time.Time `json:"deployedAt"`
}

func deployIISWithOps(ctx context.Context, payload iisDeployPayload, bundle certificateBundle, ops iisDeploymentOps) (json.RawMessage, error) {
	if ops.deploy == nil || ops.rollback == nil || ops.verify == nil {
		return nil, errors.New("IIS deployment runtime is incomplete")
	}
	siteName := strings.TrimSpace(payload.SiteName)
	if siteName == "" || len(siteName) > 128 || strings.ContainsAny(siteName, "\x00\r\n") {
		return nil, errors.New("a valid IIS site name is required (maximum 128 characters)")
	}
	serverName, err := domain.NormalizeHostname(payload.ServerName)
	if err != nil || strings.HasPrefix(serverName, "*.") {
		return nil, errors.New("a concrete certificate hostname is required")
	}
	httpsPort := payload.HTTPSPort
	if httpsPort == 0 { httpsPort = 443 }
	if err := domain.ValidatePort(httpsPort); err != nil { return nil, err }
	verifyAddress := strings.TrimSpace(payload.VerifyAddress)
	if verifyAddress == "" { verifyAddress = "127.0.0.1" }
	verifyAddress, err = domain.NormalizeHostname(verifyAddress)
	if err != nil { return nil, errors.New("verification address must be a hostname or IP address") }
	verifyPort := payload.VerifyPort
	if verifyPort == 0 { verifyPort = httpsPort }
	if err := domain.ValidatePort(verifyPort); err != nil { return nil, err }
	if len(bundle.CertificatePEM) == 0 || len(bundle.CertificatePEM) > 1024*1024 ||
		len(bundle.PrivateKeyPEM) == 0 || len(bundle.PrivateKeyPEM) > 1024*1024 {
		return nil, errors.New("certificate material is empty or exceeds the 1 MiB limit")
	}
	pair, err := tls.X509KeyPair([]byte(bundle.CertificatePEM), []byte(bundle.PrivateKeyPEM))
	if err != nil { return nil, fmt.Errorf("certificate and private key do not form a valid pair: %w", err) }
	if len(pair.Certificate) == 0 { return nil, errors.New("certificate bundle does not contain a leaf certificate") }
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil { return nil, fmt.Errorf("parse leaf certificate: %w", err) }
	if err := leaf.VerifyHostname(serverName); err != nil { return nil, fmt.Errorf("certificate does not cover %s: %w", serverName, err) }
	now := time.Now().UTC()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) { return nil, errors.New("certificate is not currently valid") }
	sum := sha256.Sum256(leaf.Raw)
	fingerprint := strings.ToUpper(hex.EncodeToString(sum[:]))
	expected := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(bundle.FingerprintSHA256), ":", ""))
	if expected == "" || expected != fingerprint { return nil, errors.New("certificate fingerprint does not match the control center metadata") }
	chain := make([]*x509.Certificate, 0, len(pair.Certificate)-1)
	for _, der := range pair.Certificate[1:] {
		cert, parseErr := x509.ParseCertificate(der)
		if parseErr != nil { return nil, fmt.Errorf("parse certificate chain: %w", parseErr) }
		chain = append(chain, cert)
	}
	var passwordBytes [32]byte
	if _, err := rand.Read(passwordBytes[:]); err != nil { return nil, fmt.Errorf("generate temporary PFX password: %w", err) }
	password := base64.RawURLEncoding.EncodeToString(passwordBytes[:])
	for i := range passwordBytes { passwordBytes[i] = 0 }
	pfx, err := pkcs12.Modern2023.Encode(pair.PrivateKey, leaf, chain, password)
	if err != nil { return nil, fmt.Errorf("encode Windows certificate package: %w", err) }
	defer zeroIISBytes(pfx)
	snapshot, err := ops.deploy(ctx, iisDeploymentCommand{SiteName: siteName, ServerName: serverName, HTTPSPort: httpsPort, PFX: pfx, Password: password})
	if err != nil { return nil, fmt.Errorf("update IIS certificate binding: %w", err) }
	if err := ops.verify(ctx, verifyAddress, serverName, verifyPort, fingerprint); err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if rollbackErr := ops.rollback(rollbackCtx, snapshot); rollbackErr != nil {
			return nil, errors.Join(fmt.Errorf("IIS TLS verification failed: %w", err), fmt.Errorf("IIS binding rollback failed: %w", rollbackErr))
		}
		return nil, fmt.Errorf("IIS TLS verification failed; previous certificate binding restored: %w", err)
	}
	result, err := json.Marshal(iisDeploymentResult{
		SiteName: siteName, ServerName: serverName, HTTPSPort: httpsPort,
		Thumbprint: snapshot.Thumbprint, CertificateFingerprintSHA256: fingerprint,
		BindingInformation: snapshot.BindingInformation, TLSVerified: true,
		VerifiedAddress: verifyAddress, VerifiedPort: verifyPort, DeployedAt: time.Now().UTC(),
	})
	if err != nil { return nil, err }
	return json.RawMessage(result), nil
}

func verifyIISTLS(ctx context.Context, address, serverName string, port int, expectedFingerprint string) error {
	target := net.JoinHostPort(address, strconv.Itoa(port))
	verifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var lastErr error
	for {
		dialCtx, dialCancel := context.WithTimeout(verifyCtx, time.Second)
		conn, err := (&tls.Dialer{
			NetDialer: &net.Dialer{Timeout: time.Second},
			Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName},
		}).DialContext(dialCtx, "tcp", target)
		dialCancel()
		if err == nil {
			tlsConn, ok := conn.(*tls.Conn)
			if !ok {
				_ = conn.Close()
				return errors.New("TLS verification did not return a TLS connection")
			}
			state := tlsConn.ConnectionState()
			if len(state.PeerCertificates) == 0 {
				lastErr = errors.New("IIS HTTPS endpoint did not present a certificate")
			} else {
				sum := sha256.Sum256(state.PeerCertificates[0].Raw)
				actual := strings.ToUpper(hex.EncodeToString(sum[:]))
				if actual == expectedFingerprint {
					_ = conn.Close()
					return nil
				}
				lastErr = fmt.Errorf("served certificate fingerprint mismatch: expected %s, got %s", expectedFingerprint, actual)
			}
			_ = conn.Close()
		} else {
			lastErr = err
		}

		select {
		case <-verifyCtx.Done():
			return fmt.Errorf("IIS TLS verification did not observe the expected certificate within 10 seconds: %w", lastErr)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func zeroIISBytes(value []byte) { for i := range value { value[i] = 0 } }
