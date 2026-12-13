//go:build !linux && !windows

package agentupdate

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

func Run([]string) error {
	return errors.New("automatic Agent upgrades are supported only on Linux and Windows")
}

func launchHelper(dataDir string) error {
	return exec.Command(helperPath(dataDir), "unsupported").Run()
}

func runHelper(dataDir, command string) error {
	return exec.Command(helperPath(dataDir), command).Run()
}

func helperPath(dataDir string) string {
	return filepath.Join(dataDir, "bin", "sslguard-agent-updater")
}

func updaterDataDir() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(filepath.Dir(executable)), nil
}

func replaceFile(source, destination string) error {
	return os.Rename(source, destination)
}
