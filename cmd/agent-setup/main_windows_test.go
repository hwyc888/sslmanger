//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestDashboardEnrollment(t *testing.T) {
	server, token, name, ca, err := readDashboardEnrollment(strings.NewReader(`{"Server":"https://example.org/","Token":" abc ","Name":"节点","CA":"C:\\agent.crt"}`))
	if err != nil || server != "https://example.org" || token != "abc" || name != "节点" || ca != `C:\agent.crt` {
		t.Fatal("unexpected registration details", err)
	}
	for _, data := range []string{`{`, `{"Server":"http://example.org","Name":"x","Token":"abc"}`, `{"Server":"https://example.org","Name":"x"}`} {
		if _, _, _, _, err := readDashboardEnrollment(strings.NewReader(data)); err == nil {
			t.Error("invalid registration accepted")
		}
	}
}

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
