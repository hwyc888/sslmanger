package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestDefaultListenAddressUsesAllIPv4Interfaces(t *testing.T) {
	if defaultListenAddress != "0.0.0.0:8443" {
		t.Fatalf("default listen address=%q, want 0.0.0.0:8443", defaultListenAddress)
	}
}

func TestResolveServerNamesIncludesLocalIPv4Addresses(t *testing.T) {
	names, err := resolveServerNames("")
	if err != nil {
		t.Fatalf("resolveServerNames error=%v", err)
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		seen[name] = true
	}
	for _, required := range []string{"localhost", "127.0.0.1"} {
		if !seen[required] {
			t.Errorf("resolved server names %v do not include %q", names, required)
		}
	}

	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list interfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				continue
			}
			if !seen[ip.String()] {
				t.Errorf("resolved server names %v do not include active interface IPv4 address %q", names, ip)
			}
		}
	}
}

func TestResolveServerNamesHonorsExplicitNames(t *testing.T) {
	names, err := resolveServerNames("SSLGuard.Example.com,192.0.2.10")
	if err != nil {
		t.Fatalf("resolveServerNames error=%v", err)
	}
	if len(names) != 2 || names[0] != "sslguard.example.com" || names[1] != "192.0.2.10" {
		t.Fatalf("resolved explicit server names=%#v", names)
	}
}

func TestRunServerRequiresTLSCertificateAndKeyTogether(t *testing.T) {
	err := runServer(context.Background(), []string{"--tls-cert=server.crt"})
	if err == nil || !strings.Contains(err.Error(), "must be supplied together") {
		t.Fatalf("runServer error=%v, want paired TLS certificate/key validation", err)
	}
}

func TestRunServerRejectsUnknownFlags(t *testing.T) {
	err := runServer(context.Background(), []string{"--not-a-server-option"})
	if err == nil || !strings.Contains(err.Error(), "not defined") {
		t.Fatalf("runServer error=%v, want unknown flag error", err)
	}
}

func TestRunServerCheckConfigDoesNotCreateDataDir(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "not-created")
	if err := runServer(context.Background(), []string{"--check-config", "--data-dir=" + dataDir}); err != nil {
		t.Fatalf("check-config error=%v", err)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("check-config changed data directory state: stat error=%v", err)
	}
}

func TestRunServerCheckConfigRejectsInvalidPortsAndServerNames(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "listen port", args: []string{"--check-config", "--listen=127.0.0.1:70000"}, want: "--listen port"},
		{name: "listen host", args: []string{"--check-config", "--listen=bad host:8443"}, want: "invalid --listen host"},
		{name: "HTTP-01 port", args: []string{"--check-config", "--http-01-port=0"}, want: "--http-01-port"},
		{name: "server name", args: []string{"--check-config", "--server-names=bad host"}, want: "invalid --server-names"},
		{name: "positional argument", args: []string{"--check-config", "unexpected"}, want: "does not accept positional arguments"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := runServer(context.Background(), test.args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("runServer error=%v, want error containing %q", err, test.want)
			}
		})
	}
}

func TestNormalizeServerNamesPreservesWildcardNames(t *testing.T) {
	names, err := normalizeServerNames("*.Example.com.")
	if err != nil {
		t.Fatalf("normalizeServerNames error=%v", err)
	}
	if len(names) != 1 || names[0] != "*.example.com" {
		t.Fatalf("normalized server names=%#v, want [*.example.com]", names)
	}
}

func TestRunServerCheckConfigRejectsCorruptAgentTaskSigningKey(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, security.AgentTaskSigningKeyFile), []byte("invalid-key"), 0600); err != nil {
		t.Fatal(err)
	}
	err := runServer(context.Background(), []string{"--check-config", "--data-dir=" + dataDir})
	if err == nil || !strings.Contains(err.Error(), "validate Agent task signing key") {
		t.Fatalf("runServer error=%v, want corrupt task signing key error", err)
	}
}

func TestValidateServerConfigRejectsExpiredTLSCertificate(t *testing.T) {
	now := time.Now()
	certPath, keyPath := writeTestTLSKeyPair(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	_, err := validateServerConfig("127.0.0.1:8443", t.TempDir(), certPath, keyPath, "localhost", false, 80)
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("validateServerConfig error=%v, want expired certificate error", err)
	}
}

func TestValidateServerConfigAcceptsCurrentTLSCertificate(t *testing.T) {
	now := time.Now()
	certPath, keyPath := writeTestTLSKeyPair(t, now.Add(-time.Hour), now.Add(24*time.Hour))
	warnings, err := validateServerConfig("127.0.0.1:8443", t.TempDir(), certPath, keyPath, "localhost", false, 80)
	if err != nil {
		t.Fatalf("validateServerConfig error=%v", err)
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "does not verify certificate-chain trust") {
		t.Fatalf("missing trust-chain limitation warning: %#v", warnings)
	}
}

func TestValidateServerConfigWarnsForRemoteSelfSignedAndPrivateProbes(t *testing.T) {
	warnings, err := validateServerConfig("0.0.0.0:8443", t.TempDir(), "", "", "localhost", true, 80)
	if err != nil {
		t.Fatalf("validateServerConfig error=%v", err)
	}
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{"locally generated certificate", "private IP probing is enabled"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing warning %q in %q", want, joined)
		}
	}
}

func TestValidateServerConfigRejectsMismatchedTLSKeyPair(t *testing.T) {
	now := time.Now()
	certPath, _ := writeTestTLSKeyPair(t, now.Add(-time.Hour), now.Add(24*time.Hour))
	_, otherKeyPath := writeTestTLSKeyPair(t, now.Add(-time.Hour), now.Add(24*time.Hour))
	_, err := validateServerConfig("127.0.0.1:8443", t.TempDir(), certPath, otherKeyPath, "localhost", false, 80)
	if err == nil || !strings.Contains(err.Error(), "load server TLS certificate/key") {
		t.Fatalf("validateServerConfig error=%v, want mismatched key-pair error", err)
	}
}

func TestValidateServerConfigRejectsDataDirFile(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(dataDir, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := validateServerConfig("127.0.0.1:8443", dataDir, "", "", "localhost", false, 80)
	if err == nil || !strings.Contains(err.Error(), "--data-dir must refer to a directory") {
		t.Fatalf("validateServerConfig error=%v, want data-directory error", err)
	}
}

func TestEnsureAgentTaskSigningKeyBackfillsLegacyTasks(t *testing.T) {
	dataDir := t.TempDir()
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateAgent(domain.Agent{
		ID: "legacy-agent", Name: "legacy-agent", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "legacy-task", AgentID: "legacy-agent", Kind: "agent.ping",
		Payload: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	privateKey, err := ensureAgentTaskSigningKey(dataDir, store)
	if err != nil {
		t.Fatal(err)
	}
	items, err := store.ListAgentTasks(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Signature == "" {
		t.Fatalf("legacy task was not signed during startup: %#v", items)
	}
	encoded, err := security.EncodeAgentTaskSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := security.DecodeAgentTaskSigningPublicKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !security.VerifyAgentTaskSignature(publicKey, items[0].ID, items[0].AgentID, items[0].Kind, items[0].Payload, items[0].CreatedAt, items[0].Signature) {
		t.Fatal("backfilled legacy task signature did not verify")
	}
}

func TestEnsureAgentTaskSigningKeyFailsClosedWhenSignedTasksLoseKey(t *testing.T) {
	dataDir := t.TempDir()
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateAgent(domain.Agent{
		ID: "signed-agent", Name: "signed-agent", OS: "linux", Arch: "amd64",
		LastSeen: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAgentTask(domain.AgentTask{
		ID: "signed-task", AgentID: "signed-agent", Kind: "agent.ping",
		Payload: []byte(`{}`), Signature: "existing-signature", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureAgentTaskSigningKey(dataDir, store); err == nil {
		t.Fatal("startup should fail when signed tasks exist but their signing key is missing")
	}
	if _, err := os.Lstat(filepath.Join(dataDir, security.AgentTaskSigningKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("startup unexpectedly generated a replacement signing key: %v", err)
	}
}

func writeTestTLSKeyPair(t *testing.T, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{"sslguard.example.com"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
