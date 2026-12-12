package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/hwyc888/sslmanger/internal/agent"
)

var version = "0.6.0"
var commit = "dev"

func main() {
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
	name := fs.String("name", "", "agent display name")
	ca := fs.String("server-ca", "", "CA certificate used to verify the control center; required for the built-in self-signed server certificate")
	dataDir := fs.String("data-dir", defaultDataDir(), "agent data directory")
	_ = fs.Parse(args)
	path, err := agent.Enroll(context.Background(), *serverURL, *token, *name, *ca, *dataDir)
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
	fmt.Println("  sslguard-agent enroll --server https://host:8443 --token TOKEN --name NAME [--server-ca agent-ca.crt]")
	fmt.Println("  sslguard-agent run --config agent.json")
	fmt.Println("  sslguard-agent version")
}
