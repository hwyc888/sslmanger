package certprobe

import (
	"net"
	"testing"
)

func TestIsNonPublic(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true}, {"10.0.0.1", true}, {"192.168.1.1", true},
		{"100.64.0.1", true}, {"198.18.0.1", true}, {"203.0.113.10", true},
		{"2001:db8::1", true}, {"fc00::1", true}, {"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
	}
	for _, tc := range cases {
		if got := isNonPublic(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("isNonPublic(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}
