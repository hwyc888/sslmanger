package domain

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

var hostnameLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func NormalizeHostname(input string) (string, error) {
	host := strings.TrimSpace(strings.ToLower(input))
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "/\\:@?# \t\r\n") {
		return "", fmt.Errorf("invalid hostname")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || !hostnameLabel.MatchString(label) {
			return "", fmt.Errorf("invalid hostname label")
		}
	}
	return host, nil
}

func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	return nil
}
