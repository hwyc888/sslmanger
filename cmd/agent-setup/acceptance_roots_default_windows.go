//go:build windows && !installer_acceptance

package main

func parseAcceptanceInstallRoots(args []string) (string, string, []string, error) {
	return "", "", args, nil
}
