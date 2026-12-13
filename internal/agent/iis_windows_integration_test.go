//go:build windows && iis_integration

package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func TestDeployIISOnRealServer(t *testing.T) {
	assembly := filepath.Join(os.Getenv("windir"), "System32", "inetsrv", "Microsoft.Web.Administration.dll")
	if _, err := os.Stat(assembly); err != nil {
		t.Fatalf("IIS Management Tools are required for this integration test: %v", err)
	}
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Fatal("Windows PowerShell is required:", err)
	}

	hostname := "sslguard-" + strings.ToLower(randomIISLabel(t)) + ".example.test"
	siteName := "SSLGuard Integration " + randomIISLabel(t)
	httpPort := freeIISPort(t)
	httpsPort := freeIISPort(t)
	for httpsPort == httpPort {
		httpsPort = freeIISPort(t)
	}

	caCertificate, caKey, caPEM := newIISIntegrationCA(t, "SSLGuard IIS Integration CA")
	initialBundle := newIISIntegrationBundle(t, hostname, caCertificate, caKey, caPEM)
	trustedBundle := newIISIntegrationBundle(t, hostname, caCertificate, caKey, caPEM)
	untrustedCACertificate, untrustedCAKey, untrustedCAPEM := newIISIntegrationCA(t, "Untrusted SSLGuard IIS CA")
	untrustedBundle := newIISIntegrationBundle(t, hostname, untrustedCACertificate, untrustedCAKey, untrustedCAPEM)

	tempDir, err := os.MkdirTemp("", "sslguard-iis-integration-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	physicalPath := filepath.Join(tempDir, "site")
	if err := os.MkdirAll(physicalPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(physicalPath, "index.html"), []byte("sslguard-iis-integration-ok"), 0600); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(tempDir, "trusted-ca.cer")
	if err := os.WriteFile(caPath, caCertificate.Raw, 0600); err != nil {
		t.Fatal(err)
	}
	initialPFXPath, initialPassword := writeIISIntegrationPFX(t, tempDir, "initial.pfx", initialBundle, caCertificate)

	thumbprints := []string{
		iisBundleThumbprint(t, initialBundle),
		iisBundleThumbprint(t, trustedBundle),
		iisBundleThumbprint(t, untrustedBundle),
	}
	caThumbprint := iisCertificateThumbprint(caCertificate)
	setupPayload := map[string]any{
		"siteName": siteName,
		"hostName": hostname,
		"httpPort": httpPort,
		"httpsPort": httpsPort,
		"physicalPath": physicalPath,
		"caPath": caPath,
		"pfxPath": initialPFXPath,
		"password": initialPassword,
	}
	const setupScript = `
$ErrorActionPreference = 'Stop'
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
Import-Module WebAdministration
$ca = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes([string]$payload.caPath))
$rootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
$rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try { $rootStore.Add($ca) } finally { $rootStore.Close() }
$pfxBytes = [IO.File]::ReadAllBytes([string]$payload.pfxPath)
$flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
$collection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
$collection.Import($pfxBytes, [string]$payload.password, $flags)
$leaf = $null
foreach ($candidate in $collection) { if ($candidate.HasPrivateKey) { $leaf = $candidate; break } }
if ($null -eq $leaf) { throw 'Initial IIS PFX did not contain a private key.' }
$myStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
$myStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try { $myStore.Add($leaf) } finally { $myStore.Close() }
New-Website -Name ([string]$payload.siteName) -PhysicalPath ([string]$payload.physicalPath) -IPAddress '127.0.0.1' -Port ([int]$payload.httpPort) -HostHeader ([string]$payload.hostName) -Force | Out-Null
New-WebBinding -Name ([string]$payload.siteName) -Protocol https -IPAddress '127.0.0.1' -Port ([int]$payload.httpsPort) -HostHeader ([string]$payload.hostName) -SslFlags 1 | Out-Null
$binding = Get-WebBinding -Name ([string]$payload.siteName) -Protocol https -Port ([int]$payload.httpsPort) -HostHeader ([string]$payload.hostName) | Select-Object -First 1
if ($null -eq $binding) { throw 'The test IIS HTTPS binding was not created.' }
$binding.AddSslCertificate($leaf.Thumbprint, 'My')
Start-Website -Name ([string]$payload.siteName) | Out-Null
[Console]::Out.WriteLine('{"status":"ready"}')
`
	cleanupPayload := map[string]any{"siteName": siteName, "thumbprints": thumbprints, "caThumbprint": caThumbprint}
	const cleanupScript = `
$ErrorActionPreference = 'Continue'
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
Import-Module WebAdministration
$site = Get-Website -Name ([string]$payload.siteName) -ErrorAction SilentlyContinue
if ($null -ne $site) { Remove-Website -Name ([string]$payload.siteName) }
$myStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
$myStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try {
    foreach ($thumbprint in $payload.thumbprints) {
        $matches = $myStore.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, [string]$thumbprint, $false)
        foreach ($certificate in $matches) { $myStore.Remove($certificate) }
    }
} finally { $myStore.Close() }
$rootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
$rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try {
    $matches = $rootStore.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, [string]$payload.caThumbprint, $false)
    foreach ($certificate in $matches) { $rootStore.Remove($certificate) }
} finally { $rootStore.Close() }
`
	t.Cleanup(func() {
		if err := runIISIntegrationPowerShell(context.Background(), cleanupScript, cleanupPayload, nil); err != nil {
			t.Logf("clean up IIS integration resources: %v", err)
		}
	})

	if err := runIISIntegrationPowerShell(context.Background(), setupScript, setupPayload, nil); err != nil {
		t.Fatalf("prepare real IIS test site: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	payload := iisDeployPayload{
		CertificateID: "iis-integration-cert",
		SiteName: siteName,
		ServerName: hostname,
		HTTPSPort: httpsPort,
		VerifyAddress: "127.0.0.1",
		VerifyPort: httpsPort,
	}
	raw, err := deployIIS(ctx, payload, trustedBundle)
	if err != nil {
		t.Fatal("deploy trusted certificate to real IIS:", err)
	}
	var result iisDeploymentResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if !result.TLSVerified || result.Thumbprint != iisBundleThumbprint(t, trustedBundle) || result.ServerName != hostname {
		t.Fatalf("unexpected IIS deployment result: %#v", result)
	}
	binding, err := readIISIntegrationBinding(ctx, siteName, hostname, httpsPort)
	if err != nil {
		t.Fatal(err)
	}
	if binding.Thumbprint != result.Thumbprint || binding.SSLFlags&1 == 0 || binding.StoreName != "My" {
		t.Fatalf("IIS binding was not updated with the trusted certificate and SNI: %#v", binding)
	}

	if _, err := deployIIS(ctx, payload, untrustedBundle); err == nil {
		t.Fatal("expected IIS TLS verification to reject a certificate from an untrusted CA")
	} else if !strings.Contains(err.Error(), "previous certificate binding restored") {
		t.Fatalf("untrusted certificate did not fail at TLS verification and roll back the binding: %v", err)
	}
	binding, err = readIISIntegrationBinding(ctx, siteName, hostname, httpsPort)
	if err != nil {
		t.Fatal(err)
	}
	if binding.Thumbprint != result.Thumbprint || binding.SSLFlags&1 == 0 || binding.StoreName != "My" {
		t.Fatalf("IIS rollback did not restore the previously deployed certificate binding: %#v", binding)
	}
	if err := verifyIISTLS(ctx, "127.0.0.1", hostname, httpsPort, trustedBundle.FingerprintSHA256); err != nil {
		t.Fatalf("IIS is not serving the restored trusted certificate: %v", err)
	}
}

type iisIntegrationBindingState struct {
	BindingInformation string
	Thumbprint string
	StoreName string
	SSLFlags int
}

func readIISIntegrationBinding(ctx context.Context, siteName, hostname string, port int) (iisIntegrationBindingState, error) {
	payload := map[string]any{"siteName": siteName, "hostName": hostname, "httpsPort": port}
	const script = `
$ErrorActionPreference = 'Stop'
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$assembly = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
Add-Type -Path $assembly
$manager = New-Object Microsoft.Web.Administration.ServerManager
try {
    $site = $manager.Sites | Where-Object { $_.Name -ceq [string]$payload.siteName } | Select-Object -First 1
    if ($null -eq $site) { throw 'IIS test site disappeared.' }
    $matches = @()
    foreach ($binding in $site.Bindings) {
        if ($binding.Protocol -ne 'https') { continue }
        $parts = [regex]::Match($binding.BindingInformation, '^(.*):([0-9]{1,5}):([^:]*)$')
        if ($parts.Success -and [int]$parts.Groups[2].Value -eq [int]$payload.httpsPort -and [string]::Equals($parts.Groups[3].Value, [string]$payload.hostName, [System.StringComparison]::OrdinalIgnoreCase)) { $matches += $binding }
    }
    if ($matches.Count -ne 1) { throw ('Expected one test binding, found ' + $matches.Count) }
    $binding = $matches[0]
    $thumbprint = [BitConverter]::ToString($binding.CertificateHash).Replace('-', '')
    $result = @{ bindingInformation = [string]$binding.BindingInformation; thumbprint = $thumbprint; storeName = [string]$binding.CertificateStoreName; sslFlags = [int]$binding.SslFlags }
    [Console]::Out.WriteLine(($result | ConvertTo-Json -Compress))
} finally { $manager.Dispose() }
`
	var result struct {
		BindingInformation string `json:"bindingInformation"`
		Thumbprint string `json:"thumbprint"`
		StoreName string `json:"storeName"`
		SSLFlags int `json:"sslFlags"`
	}
	if err := runIISIntegrationPowerShell(ctx, script, payload, &result); err != nil {
		return iisIntegrationBindingState{}, err
	}
	return iisIntegrationBindingState{BindingInformation: result.BindingInformation, Thumbprint: result.Thumbprint, StoreName: result.StoreName, SSLFlags: result.SSLFlags}, nil
}

func runIISIntegrationPowerShell(ctx context.Context, script string, payload any, output any) error {
	input, err := json.Marshal(payload)
	if err != nil { return err }
	command := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
	command.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if len(message) > 2048 { message = message[:2048] }
		if message == "" { return fmt.Errorf("IIS integration PowerShell failed: %w", err) }
		return fmt.Errorf("IIS integration PowerShell failed: %s: %w", message, err)
	}
	if output == nil { return nil }
	if stdout.Len() == 0 || stdout.Len() > 64*1024 { return errors.New("IIS integration PowerShell returned an invalid response") }
	if err := json.Unmarshal(stdout.Bytes(), output); err != nil { return fmt.Errorf("decode IIS integration response: %w", err) }
	return nil
}

func freeIISPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil { t.Fatal(err) }
	return port
}

func randomIISLabel(t *testing.T) string {
	t.Helper()
	var value [4]byte
	if _, err := rand.Read(value[:]); err != nil { t.Fatal(err) }
	return hex.EncodeToString(value[:])
}

func newIISIntegrationCA(t *testing.T, commonName string) (*x509.Certificate, crypto.Signer, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil { t.Fatal(err) }
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{CommonName: commonName},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(48*time.Hour),
		IsCA: true,
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil { t.Fatal(err) }
	certificate, err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	return certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newIISIntegrationBundle(t *testing.T, hostname string, ca *x509.Certificate, caKey crypto.Signer, caPEM []byte) certificateBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil { t.Fatal(err) }
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{CommonName: hostname},
		DNSNames: []string{hostname},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24*time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil { t.Fatal(err) }
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil { t.Fatal(err) }
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	fingerprint := sha256.Sum256(der)
	return certificateBundle{CertificatePEM: string(append(certPEM, caPEM...)), PrivateKeyPEM: string(keyPEM), FingerprintSHA256: strings.ToUpper(hex.EncodeToString(fingerprint[:]))}
}

func writeIISIntegrationPFX(t *testing.T, dir, name string, bundle certificateBundle, ca *x509.Certificate) (string, string) {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(bundle.CertificatePEM), []byte(bundle.PrivateKeyPEM))
	if err != nil { t.Fatal(err) }
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil { t.Fatal(err) }
	var passwordBytes [24]byte
	if _, err := rand.Read(passwordBytes[:]); err != nil { t.Fatal(err) }
	password := base64.RawURLEncoding.EncodeToString(passwordBytes[:])
	pfx, err := pkcs12.Modern2023.Encode(pair.PrivateKey, leaf, []*x509.Certificate{ca}, password)
	if err != nil { t.Fatal(err) }
	defer zeroIISBytes(pfx)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pfx, 0600); err != nil { t.Fatal(err) }
	return path, password
}

func iisBundleThumbprint(t *testing.T, bundle certificateBundle) string {
	t.Helper()
	block, _ := pem.Decode([]byte(bundle.CertificatePEM))
	if block == nil { t.Fatal("invalid IIS test certificate PEM") }
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil { t.Fatal(err) }
	return iisCertificateThumbprint(certificate)
}

func iisCertificateThumbprint(certificate *x509.Certificate) string {
	sum := sha1.Sum(certificate.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
