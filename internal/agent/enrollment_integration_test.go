package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/server"
	"github.com/hwyc888/sslmanger/internal/storage"
}

func TestEnrollmentAndHeartbeatOverRealHTTPSAndMTLS(t *testing.T) {
	dataDir := t.TempDir()
	ca, err := security.EnsureAuthority(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, serverKey, err := security.EnsureServerCertificate(dataDir, ca, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate)

	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const enrollmentToken = "one-time-enrollment-token"
	if err := store.AddEnrollmentToken("enrollment-test", security.TokenHash(enrollmentToken), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	app := server.New(store, "admin-token", enrollmentToken, "", ca, false, "test-server")
	testServer := httptest.NewUnstartedServer(app.Handler())
	testServer.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs: roots,
	}
	testServer.StartTLS()
	defer testServer.Close()

	agentDir := filepath.Join(t.TempDir(), "agent")
	configPath, err := Enroll(context.Background(), testServer.URL, enrollmentToken, "e2e-agent", filepath.Join(dataDir, "agent-ca.crt"), agentDir)
	if err != nil {
		t.Fatalf("HTTPS enrollment failed: %v", err)
	}
	var cfg Config
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(configBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.AgentID == "" || cfg.CertFile == "" || cfg.KeyFile == "" || cfg.ServerCAFile == "" {
		t.Fatalf("enrollment did not persist the complete mTLS identity: %#v", cfg)
	}

	clientCert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs: roots,
			Certificates: []tls.Certificate{clientCert},
		}},
	}
	if err := heartbeat(context.Background(), client, cfg); err != nil {
		t.Fatalf("mTLS heartbeat failed: %v", err)
	}
	registered, err := store.GetAgent(cfg.AgentID)
	if err != nil {
		t.Fatalf("read registered Agent: %v", err)
	}
	if registered.Name != "e2e-agent" || registered.Version != Version || registered.Status != "online" {
		t.Fatalf("unexpected registered Agent after mTLS heartbeat: %#v", registered)
	}

	withoutClientCertificate := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs: roots,
		}},
	}
	if err := heartbeat(context.Background(), withoutClientCertificate, cfg); err == nil {
		t.Fatal("heartbeat without a client certificate unexpectedly succeeded")
	}
}
