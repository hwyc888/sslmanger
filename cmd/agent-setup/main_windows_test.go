//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestNormalizeServerURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "https URL", input: "https://sslguard.example.com:8443", want: "https://sslguard.example.com:8443"},
		{name: "trailing slash", input: "https://sslguard.example.com:8443/", want: "https://sslguard.example.com:8443"},
		{name: "http rejected", input: "http://sslguard.example.com:8443", wantErr: true},
		{name: "path rejected", input: "https://sslguard.example.com/console", wantErr: true},
		{name: "query rejected", input: "https://sslguard.example.com?token=x", wantErr: true},
		{name: "userinfo rejected", input: "https://user@sslguard.example.com", wantErr: true},
		{name: "missing host rejected", input: "https://", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizeServerURL(test.input)
			if (err != nil) != test.wantErr {
				t.Fatalf("normalizeServerURL(%q) error=%v, wantErr=%v", test.input, err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Fatalf("normalizeServerURL(%q)=%q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestCopyFileAtomicReplacesExistingFile(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.exe")
	destination := filepath.Join(dir, "sslguard-agent.exe")
	if err := os.WriteFile(source, []byte("new executable"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("old executable"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := copyFileAtomic(source, destination); err != nil {
		t.Fatalf("copyFileAtomic() error = %v", err)
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new executable" {
		t.Fatalf("destination content = %q, want %q", got, "new executable")
	}
	leftovers, err := filepath.Glob(filepath.Join(dir, "sslguard-agent.exe.*.new"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary replacement files remain: %v", leftovers)
	}
}

func TestCopyFileAtomicWaitsForLockedDestination(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.exe")
	destination := filepath.Join(dir, "sslguard-agent-updater.exe")
	if err := os.WriteFile(source, []byte("new updater"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("old updater"), 0755); err != nil {
		t.Fatal(err)
	}

	name, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("lock destination: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- copyFileAtomic(source, destination)
	}()
	time.Sleep(750 * time.Millisecond)
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("copyFileAtomic() did not retry after the destination lock was released: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("copyFileAtomic() did not finish after the destination lock was released")
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new updater" {
		t.Fatalf("destination content = %q, want %q", got, "new updater")
	}
}
