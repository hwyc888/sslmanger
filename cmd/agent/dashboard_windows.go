package main

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

//go:embed dashboard.ps1
var dashboard string

func openDashboard() {
	windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole").Call()
	if err := launchDashboard(); err != nil {
		title, _ := windows.UTF16PtrFromString("SSLGuard Agent")
		message, _ := windows.UTF16PtrFromString("无法打开管理窗口，请检查管理员权限和 Windows PowerShell。\n" + err.Error())
		windows.MessageBox(0, message, title, windows.MB_ICONERROR)
		os.Exit(1)
	}
}

func launchDashboard() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		verb, _ := windows.UTF16PtrFromString("runas")
		file, _ := windows.UTF16PtrFromString(exe)
		return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_HIDE)
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"),
		"-NoProfile", "-NonInteractive", "-STA", "-Command", dashboard)
	cmd.Dir = system
	cmd.Env = append(os.Environ(), "SSLGUARD_PACKAGE="+filepath.Dir(exe), "SSLGUARD_VERSION="+version)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	// Let the worker executable exit so an open dashboard cannot block upgrades.
	return cmd.Start()
}
