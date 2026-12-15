//go:build windows && installer_acceptance

package main

import (
	"fmt"
	"path/filepath"
)

func parseAcceptanceInstallRoots(args []string) (string, string, []string, error) {
	var root string
	remaining := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] != "--acceptance-root" {
			remaining = append(remaining, args[i])
			continue
		}
		if root != "" || i+1 >= len(args) || args[i+1] == "" {
			return "", "", nil, fmt.Errorf("--acceptance-root requires exactly one non-empty path")
		}
		root = args[i+1]
		i++
	}
	if root == "" {
		return "", "", remaining, nil
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return "", "", nil, fmt.Errorf("resolve acceptance root: %w", err)
	}
	return filepath.Join(absoluteRoot, "ProgramFiles"), filepath.Join(absoluteRoot, "ProgramData"), remaining, nil
}
