package main

import (
	"context"
	"strings"
	"testing"
)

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
