package domain

import "testing"

func TestNormalizeHostname(t *testing.T) {
	cases := map[string]string{
		" Example.COM. ": "example.com",
		"127.0.0.1":      "127.0.0.1",
	}
	for input, want := range cases {
		got, err := NormalizeHostname(input)
		if err != nil {
			t.Fatalf("NormalizeHostname(%q): %v", input, err)
		}
		if got != want {
			t.Fatalf("NormalizeHostname(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNormalizeHostnameRejectsURLAndInvalidLabels(t *testing.T) {
	for _, input := range []string{"https://example.com", "example.com/path", "bad..example.com", "-bad.example.com", ""} {
		if _, err := NormalizeHostname(input); err == nil {
			t.Errorf("NormalizeHostname(%q) expected error", input)
		}
	}
}

func TestValidatePort(t *testing.T) {
	for _, port := range []int{1, 443, 65535} {
		if err := ValidatePort(port); err != nil {
			t.Errorf("port %d: %v", port, err)
		}
	}
	for _, port := range []int{0, -1, 65536} {
		if err := ValidatePort(port); err == nil {
			t.Errorf("port %d expected error", port)
		}
	}
}
