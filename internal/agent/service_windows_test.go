//go:build windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteServiceFailureLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-service.log")
	want := "TLS private key access denied"
	if err := writeServiceFailureLog(path, errors.New(want)); err != nil {
		t.Fatalf("writeServiceFailureLog() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), want) {
		t.Fatalf("service log %q does not contain %q", data, want)
	}
}
