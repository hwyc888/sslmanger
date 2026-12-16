package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hwyc888/sslmanger/internal/agent"
)

var version = "0.7.0"
var commit = "dev"

func main() {
	if runtime.GOOS == "windows" && (len(os.Args) == 1 || len(os.Args) == 2 && os.Args[1] == "gui") {
		openDashboard()
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("SSLGuard Agent %s (%s)\n", version, commit)
	case "enroll":
		enroll(os.Args[2:])
	case "run":
		run(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func enroll(args []string) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	serverURL := fs.String("server", "", "control center HTTPS URL")
	token := fs.String("token", "", "one-time enrollment token")
	tokenFile := fs.String("token-file", "", "read the one-time enrollment token from a private file")
	name := fs.String("name", "", "agent display name")
	ca := fs.String("server-ca", "", "CA certificate used to verify the control center; required for the built-in self-signed server certificate")
	dataDir := fs.String("data-dir", defaultDataDir(), "agent data directory")
	_ = fs.Parse(args)
	enrollmentToken := *token
	if *tokenFile != "" {
		if enrollmentToken != "" {
			slog.Error("use either --token or --token-file, not both")
			os.Exit(2)
		}
		var err error
		enrollmentToken, err = readEnrollmentToken(*tokenFile)
		if err != nil {
			slog.Error("read enrollment token file", "error", err)
			os.Exit(1)
		}
	}
	path, err := agent.Enroll(context.Background(), *serverURL, enrollmentToken, *name, *ca, *dataDir)
	if err != nil {
		slog.Error("agent enrollment failed", "error", err)
		os.Exit(1)
	}
	fmt.Printf("Agent enrolled successfully. Config: %s\n", path)
	fmt.Println("Start the agent with: sslguard-agent.exe run --config " + path)
}

func run(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	config := fs.String("config", filepath.Join(defaultDataDir(), "agent.json"), "agent configuration file")
	_ = fs.Parse(args)
	err := agent.RunAsService(func(ctx context.Context) error {
		slog.Info("SSLGuard Agent starting", "version", version, "config", *config)
		return agent.Run(ctx, *config)
	})
	if err != nil {
		slog.Error("agent stopped", "error", err)
		os.Exit(1)
	}
}

func readEnrollmentToken(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 4096 || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("enrollment token file must be a private regular file no larger than 4 KiB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("enrollment token file is empty")
	}
	return token, nil
}

func defaultDataDir() string {
	if v := os.Getenv("PROGRAMDATA"); v != "" {
		return filepath.Join(v, "SSLGuard", "Agent")
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return filepath.Join(v, "sslguard-agent")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "share", "sslguard-agent")
	}
	return "./sslguard-agent-data"
}

func usage() {
	fmt.Println("SSLGuard Agent")
	if runtime.GOOS == "windows" {
		fmt.Println("  sslguard-agent gui")
	}
	fmt.Println("  sslguard-agent enroll --server https://host:8443 (--token TOKEN | --token-file FILE) --name NAME [--server-ca agent-ca.crt]")
	fmt.Println("  sslguard-agent run --config agent.json")
	fmt.Println("  sslguard-agent version")
}
