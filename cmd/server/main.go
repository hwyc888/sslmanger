package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/agent"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/server"
	"github.com/hwyc888/sslmanger/internal/storage"
)

var version = "0.6.0"
var commit = "dev"

func main() {
	err := agent.RunAsNamedService("SSLGuardServer", func(ctx context.Context) error {
		return runServer(ctx, os.Args[1:])
	})
	if err != nil {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func runServer(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("sslguard-server", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	listen := flags.String("listen", "127.0.0.1:8443", "HTTPS listen address")
	dataDir := flags.String("data-dir", "./data", "persistent data directory")
	tlsCert := flags.String("tls-cert", "", "custom TLS certificate PEM")
	tlsKey := flags.String("tls-key", "", "custom TLS private key PEM")
	serverNames := flags.String("server-names", "localhost,127.0.0.1", "DNS names or IP addresses in the auto-generated server certificate")
	allowPrivate := flags.Bool("allow-private-probes", false, "allow probing private IP addresses; enable only for trusted internal networks")
	http01Port := flags.Int("http-01-port", 80, "TCP port used for ACME HTTP-01 challenges")
	showVersion := flags.Bool("version", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Printf("SSLGuard Server %s (%s)\n", version, commit)
		return nil
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("--tls-cert and --tls-key must be supplied together")
	}
	if err := os.MkdirAll(*dataDir, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	adminToken, adminCreated, err := security.EnsureToken(filepath.Join(*dataDir, "admin.token"), "SSLGUARD_ADMIN_TOKEN")
	if err != nil {
		return fmt.Errorf("initialize admin token: %w", err)
	}
	enrollToken, enrollCreated, err := security.EnsureToken(filepath.Join(*dataDir, "enrollment.token"), "SSLGUARD_ENROLLMENT_TOKEN")
	if err != nil {
		return fmt.Errorf("initialize enrollment token: %w", err)
	}
	ca, err := security.EnsureAuthority(*dataDir)
	if err != nil {
		return fmt.Errorf("initialize agent CA: %w", err)
	}
	certPath, keyPath := *tlsCert, *tlsKey
	if certPath == "" {
		names := strings.Split(*serverNames, ",")
		certPath, keyPath, err = security.EnsureServerCertificate(*dataDir, ca, names)
		if err != nil {
			return fmt.Errorf("create server certificate: %w", err)
		}
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load server TLS certificate: %w", err)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(ca.Certificate)
	store, err := storage.Open(filepath.Join(*dataDir, "sslguard.db"))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer store.Close()
	bootstrapID, err := security.NewID()
	if err != nil {
		return fmt.Errorf("create bootstrap enrollment ID: %w", err)
	}
	if err = store.AddEnrollmentToken(bootstrapID, security.TokenHash(enrollToken), time.Now().UTC().AddDate(1, 0, 0)); err != nil {
		return fmt.Errorf("store bootstrap enrollment token: %w", err)
	}
	vault, err := security.NewVault(*dataDir)
	if err != nil {
		return fmt.Errorf("initialize encryption vault: %w", err)
	}
	app := server.New(store, adminToken, enrollToken, filepath.Join(*dataDir, "enrollment.token"), ca, *allowPrivate, version)
	app.SetACMEService(acme.New(store, vault, *http01Port))
	app.SetNotificationService(notifications.New(store, vault))
	app.SetApprovalVault(vault)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientRoots}
	httpServer := &http.Server{Addr: *listen, Handler: app.Handler(), TLSConfig: tlsConfig, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 1 << 20}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	app.StartAutomation(runCtx)
	go func() {
		<-runCtx.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	if adminCreated {
		slog.Warn("generated initial administrator bearer token; read it from the protected file and keep it secret", "path", filepath.Join(*dataDir, "admin.token"))
	}
	if enrollCreated {
		slog.Warn("generated initial one-time agent enrollment token; read it from the protected file and keep it secret", "path", filepath.Join(*dataDir, "enrollment.token"))
	}
	caSum := security.Fingerprint(ca.Certificate)
	host, _, _ := net.SplitHostPort(*listen)
	slog.Info("SSLGuard control center starting", "version", version, "commit", commit, "listen", *listen, "url", "https://"+net.JoinHostPort(host, portOf(*listen)), "dataDir", *dataDir, "agentCAFingerprintSHA256", caSum, "agentCACertificate", filepath.Join(*dataDir, "agent-ca.crt"))
	if err := httpServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("listen and serve HTTPS: %w", err)
	}
	return nil
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "8443"
	}
	return port
}
