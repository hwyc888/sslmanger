//go:build windows

package main

import (
	"net"
	"strings"
	"testing"
)

func TestCheckControlCenterConnectivity(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := checkControlCenterConnectivity("https://" + address); err != nil {
		t.Fatalf("reachable control center was rejected: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	err = checkControlCenterConnectivity("https://" + address)
	if err == nil || !strings.Contains(err.Error(), "拒绝了 TCP 连接") {
		t.Fatalf("closed TCP port error = %v, want actionable connection-refused guidance", err)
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
