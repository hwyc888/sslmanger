package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/server"
	"github.com/hwyc888/sslmanger/internal/storage"
	"github.com/hwyc888/sslmanger/internal/notifications"
)

var version = "0.6.0"
var commit = "dev"

func main() {
	listen := flag.String("listen", "127.0.0.1:8443", "HTTPS listen address")
	dataDir := flag.String("data-dir", "./data", "persistent data directory")
	tlsCert := flag.String("tls-cert", "", "custom TLS certificate PEM")
	tlsKey := flag.String("tls-key", "", "custom TLS private key PEM")
	serverNames := flag.String("server-names", "localhost,127.0.0.1", "DNS names or IP addresses in the auto-generated server certificate")
	allowPrivate := flag.Bool("allow-private-probes", false, "allow probing private IP addresses; enable only for trusted internal networks")
	http01Port := flag.Int("http-01-port", 80, "TCP port used for ACME HTTP-01 challenges")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("SSLGuard Server %s (%s)\n", version, commit)
		return
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		slog.Error("--tls-cert and --tls-key must be supplied together")
		os.Exit(2)
	}
	if err := os.MkdirAll(*dataDir, 0700); err != nil {
		slog.Error("create data directory", "error", err)
		os.Exit(1)
	}
	adminToken, adminCreated, err := security.EnsureToken(filepath.Join(*dataDir, "admin.token"), "SSLGUARD_ADMIN_TOKEN")
	if err != nil {
		slog.Error("initialize admin token", "error", err)
		os.Exit(1)
	}
	enrollToken, enrollCreated, err := security.EnsureToken(filepath.Join(*dataDir, "enrollment.token"), "SSLGUARD_ENROLLMENT_TOKEN")
	if err != nil {
		slog.Error("initialize enrollment token", "error", err)
		os.Exit(1)
	}
	ca, err := security.EnsureAuthority(*dataDir)
	if err != nil {
		slog.Error("initialize agent CA", "error", err)
		os.Exit(1)
	}
	certPath, keyPath := *tlsCert, *tlsKey
	if certPath == "" {
		names := strings.Split(*serverNames, ",")
		certPath, keyPath, err = security.EnsureServerCertificate(*dataDir, ca, names)
		if err != nil {
			slog.Error("create server certificate", "error", err)
			os.Exit(1)
		}
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		slog.Error("load server TLS certificate", "error", err)
		os.Exit(1)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(ca.Certificate)
	store, err := storage.Open(filepath.Join(*dataDir, "sslguard.db"))
	if err != nil {
		slog.Error("open database", "error", err)
		os.Exit(1)
	}
	defer store.Close()
	bootstrapID, _ := security.NewID()
	if err = store.AddEnrollmentToken(bootstrapID, security.TokenHash(enrollToken), time.Now().UTC().AddDate(1, 0, 0)); err != nil {
		slog.Error("store bootstrap enrollment token", "error", err)
		os.Exit(1)
	}
	vault, err := security.NewVault(*dataDir)
	if err != nil {
		slog.Error("initialize encryption vault", "error", err)
		os.Exit(1)
	}
	app := server.New(store, adminToken, enrollToken, filepath.Join(*dataDir, "enrollment.token"), ca, *allowPrivate, version)
	app.SetACMEService(acme.New(store, vault, *http01Port))
	app.SetNotificationService(notifications.New(store, vault))
	app.SetApprovalVault(vault)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientRoots}
	httpServer := &http.Server{Addr: *listen, Handler: app.Handler(), TLSConfig: tlsConfig, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 1 << 20}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app.StartAutomation(ctx)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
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
	if err := httpServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "8443"
	}
	return port
}
