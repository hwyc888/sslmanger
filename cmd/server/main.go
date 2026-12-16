package main

import (
	"context"
	"crypto/ed25519"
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
	"strconv"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/agent"
	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/server"
	"github.com/hwyc888/sslmanger/internal/storage"
)

var version = "0.7.0"
var commit = "dev"

const defaultListenAddress = "0.0.0.0:8443"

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
	listen := flags.String("listen", defaultListenAddress, "HTTPS listen address")
	dataDir := flags.String("data-dir", "./data", "persistent data directory")
	tlsCert := flags.String("tls-cert", "", "custom TLS certificate PEM")
	tlsKey := flags.String("tls-key", "", "custom TLS private key PEM")
	serverNames := flags.String("server-names", "", "DNS names or IP addresses in the auto-generated server certificate; empty auto-detects local names and IPv4 addresses")
	allowPrivate := flags.Bool("allow-private-probes", false, "allow probing private IP addresses; enable only for trusted internal networks")
	http01Port := flags.Int("http-01-port", 80, "TCP port used for ACME HTTP-01 challenges")
	checkConfig := flags.Bool("check-config", false, "validate server configuration and exit")
	showVersion := flags.Bool("version", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *checkConfig && flags.NArg() > 0 {
		return errors.New("--check-config does not accept positional arguments")
	}
	if *showVersion {
		fmt.Printf("SSLGuard Server %s (%s)\n", version, commit)
		return nil
	}
	warnings, err := validateServerConfig(*listen, *dataDir, *tlsCert, *tlsKey, *serverNames, *allowPrivate, *http01Port)
	if err != nil {
		return err
	}
	if *checkConfig {
		for _, warning := range warnings {
			fmt.Fprintf(os.Stderr, "WARNING: %s\n", warning)
		}
		fmt.Println("SSLGuard Server configuration is valid")
		return nil
	}
	for _, warning := range warnings {
		slog.Warn("server configuration warning", "warning", warning)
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
	var generatedServerNames []string
	if certPath == "" {
		generatedServerNames, err = resolveServerNames(*serverNames)
		if err != nil {
			return err
		}
		certPath, keyPath, err = security.EnsureServerCertificate(*dataDir, ca, generatedServerNames)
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
	taskSigningKey, err := ensureAgentTaskSigningKey(*dataDir, store)
	if err != nil {
		return err
	}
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
	app := server.NewWithTaskSigningKey(store, adminToken, enrollToken, filepath.Join(*dataDir, "enrollment.token"), ca, *allowPrivate, version, taskSigningKey)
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
	slog.Info("SSLGuard control center starting", "version", version, "commit", commit, "listen", *listen, "serverCertificateNames", generatedServerNames, "dataDir", *dataDir, "agentCAFingerprintSHA256", caSum, "agentCACertificate", filepath.Join(*dataDir, "agent-ca.crt"))
	if err := httpServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("listen and serve HTTPS: %w", err)
	}
	return nil
}

func validateServerConfig(listen, dataDir, tlsCert, tlsKey, serverNames string, allowPrivateProbes bool, http01Port int) ([]string, error) {
	if (tlsCert == "") != (tlsKey == "") {
		return nil, errors.New("--tls-cert and --tls-key must be supplied together")
	}
	host, listenPort, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("invalid --listen address: %w", err)
	}
	if err := validateListenHost(host); err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(listenPort)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("--listen port must be between 1 and 65535")
	}
	if err := domain.ValidatePort(http01Port); err != nil {
		return nil, fmt.Errorf("--http-01-port: %w", err)
	}
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("--data-dir must not be empty")
	}
	if info, err := os.Stat(dataDir); err == nil {
		if !info.IsDir() {
			return nil, errors.New("--data-dir must refer to a directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect --data-dir: %w", err)
	}
	if err := security.ValidateAgentTaskSigningKeyFile(dataDir); err != nil {
		return nil, fmt.Errorf("validate Agent task signing key: %w", err)
	}

	var warnings []string
	if tlsCert == "" {
		if _, err := resolveServerNames(serverNames); err != nil {
			return nil, err
		}
		if !isLoopbackListenHost(host) {
			warnings = append(warnings, "non-loopback listener uses a locally generated certificate signed by SSLGuard's private Agent CA; remote clients must trust agent-ca.crt and connect using a hostname or IP listed in the certificate, or configure --tls-cert and --tls-key")
		}
	} else {
		pair, err := tls.LoadX509KeyPair(tlsCert, tlsKey)
		if err != nil {
			return nil, fmt.Errorf("load server TLS certificate/key: %w", err)
		}
		if len(pair.Certificate) == 0 {
			return nil, errors.New("--tls-cert does not contain a certificate")
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse --tls-cert: %w", err)
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) {
			return nil, errors.New("--tls-cert is not valid yet")
		}
		if !now.Before(leaf.NotAfter) {
			return nil, errors.New("--tls-cert has expired")
		}
		if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
			return nil, errors.New("--tls-cert must contain DNS or IP Subject Alternative Names")
		}
		if len(leaf.ExtKeyUsage) > 0 {
			serverAuth := false
			for _, usage := range leaf.ExtKeyUsage {
				if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
					serverAuth = true
					break
				}
			}
			if !serverAuth {
				return nil, errors.New("--tls-cert is not valid for server authentication")
			}
		}
		warnings = append(warnings, "TLS certificate/key and validity dates passed; this check does not verify certificate-chain trust or hostname matching for remote clients")
	}
	if allowPrivateProbes {
		warnings = append(warnings, "private IP probing is enabled; this increases SSRF exposure and should be limited to trusted internal deployments")
	}
	return warnings, nil
}

func normalizeServerNames(value string) ([]string, error) {
	names := make([]string, 0)
	for _, raw := range strings.Split(value, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		wildcard := strings.HasPrefix(raw, "*.")
		candidate := strings.TrimPrefix(raw, "*.")
		name, err := domain.NormalizeHostname(candidate)
		if err != nil {
			return nil, fmt.Errorf("invalid --server-names entry %q: %w", raw, err)
		}
		if wildcard {
			name = "*." + name
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, errors.New("--server-names must contain at least one DNS name or IP address")
	}
	return names, nil
}

func resolveServerNames(value string) ([]string, error) {
	if strings.TrimSpace(value) != "" {
		return normalizeServerNames(value)
	}

	names := []string{"localhost", "127.0.0.1"}
	if hostname, err := os.Hostname(); err == nil {
		names = append(names, hostname)
	}
	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addresses, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, address := range addresses {
				var ip net.IP
				switch value := address.(type) {
				case *net.IPNet:
					ip = value.IP
				case *net.IPAddr:
					ip = value.IP
				}
				if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
					continue
				}
				names = append(names, ip.String())
			}
		}
	}

	unique := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		normalized, err := domain.NormalizeHostname(name)
		if err != nil {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		unique = append(unique, normalized)
	}
	return unique, nil
}

func validateListenHost(host string) error {
	if host == "" {
		return nil
	}
	ipHost := host
	if zone := strings.LastIndex(host, "%"); zone > 0 {
		ipHost = host[:zone]
	}
	if ip := net.ParseIP(ipHost); ip != nil {
		if strings.Contains(host, "%") && ip.To4() != nil {
			return errors.New("invalid IPv4 zone in --listen address")
		}
		return nil
	}
	if _, err := domain.NormalizeHostname(host); err != nil {
		return fmt.Errorf("invalid --listen host: %w", err)
	}
	return nil
}

func isLoopbackListenHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ipHost := host
	if zone := strings.LastIndex(host, "%"); zone > 0 {
		ipHost = host[:zone]
	}
	ip := net.ParseIP(ipHost)
	return ip != nil && ip.IsLoopback()
}

func ensureAgentTaskSigningKey(dataDir string, store *storage.Store) (ed25519.PrivateKey, error) {
	keyPath := filepath.Join(dataDir, security.AgentTaskSigningKeyFile)
	if _, err := os.Lstat(keyPath); errors.Is(err, os.ErrNotExist) {
		hasSignedTasks, signedErr := store.HasSignedAgentTasks()
		if signedErr != nil {
			return nil, fmt.Errorf("inspect signed Agent tasks: %w", signedErr)
		}
		if hasSignedTasks {
			return nil, fmt.Errorf("%s is missing but the database contains signed Agent tasks; restore it from a protected backup", security.AgentTaskSigningKeyFile)
		}
	} else if err != nil {
		return nil, fmt.Errorf("inspect Agent task signing key: %w", err)
	}
	taskSigningKey, err := security.EnsureAgentTaskSigningKey(dataDir)
	if err != nil {
		return nil, fmt.Errorf("initialize Agent task signing key: %w", err)
	}
	if err = store.SignUnsignedAgentTasks(func(task domain.AgentTask) (string, error) {
		return security.SignAgentTask(taskSigningKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt)
	}); err != nil {
		return nil, fmt.Errorf("sign legacy Agent tasks: %w", err)
	}
	return taskSigningKey, nil
}
