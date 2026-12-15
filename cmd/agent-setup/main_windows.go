//go:build windows

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hwyc888/sslmanger/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName        = "SSLGuardAgent"
	serviceDisplayName = "SSLGuard Agent"
)

var setupVersion = "0.7.0"

func main() {
	rawArgs := os.Args[1:]
	programFilesOverride, programDataOverride, args, err := parseAcceptanceInstallRoots(rawArgs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(args) == 1 {
		switch args[0] {
		case "--version":
			fmt.Printf("SSLGuard Agent Setup %s\n", setupVersion)
			return
		case "--check-package":
			if _, err := validatePackage(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println("SSLGuard Agent installation package is valid.")
			return
		}
	}

	uninstallerExecutable := strings.EqualFold(filepath.Base(os.Args[0]), "SSLGuard-Agent-Uninstall.exe")
	uninstallMode := uninstallerExecutable || len(args) > 0 && args[0] == "--uninstall"
	purgeData := uninstallerExecutable && len(args) == 1 && args[0] == "--purge-data" ||
		!uninstallerExecutable && len(args) == 2 && args[0] == "--uninstall" && args[1] == "--purge-data"
	validUninstallArgs := uninstallerExecutable && (len(args) == 0 || len(args) == 1 && args[0] == "--purge-data") ||
		!uninstallerExecutable && (len(args) == 1 && args[0] == "--uninstall" ||
			len(args) == 2 && args[0] == "--uninstall" && args[1] == "--purge-data")
	if uninstallMode && !validUninstallArgs || !uninstallMode && len(args) != 0 {
		fmt.Fprintln(os.Stderr, "Usage: SSLGuard-Agent-Setup.exe [--version | --check-package | --uninstall [--purge-data]]")
		os.Exit(2)
	}

	reader := bufio.NewReader(os.Stdin)
	elevated, err := isAdministrator()
	if err != nil {
		fmt.Fprintf(os.Stderr, "无法检查 Windows 管理员权限：%v\n", err)
		pause(reader)
		os.Exit(1)
	}
	if !elevated {
		if err := relaunchElevated(rawArgs); err != nil {
			fmt.Fprintf(os.Stderr, "安装需要管理员权限，且无法启动 UAC 提权：%v\n", err)
			pause(reader)
			os.Exit(1)
		}
		return
	}

	if uninstallMode {
		if err := uninstall(purgeData, programFilesOverride, programDataOverride); err != nil {
			fmt.Fprintf(os.Stderr, "卸载未完成：%v\n", err)
			pause(reader)
			os.Exit(1)
		}
		if purgeData {
			fmt.Println("SSLGuard Agent 已卸载，程序和身份数据均已删除。")
		} else {
			fmt.Println("SSLGuard Agent 已卸载；身份和配置数据已保留，可供重新安装。")
		}
		return
	}

	fmt.Println("================================================")
	fmt.Printf("       SSLGuard Agent 安装向导  v%s\n", setupVersion)
	fmt.Println("================================================")
	fmt.Println("此程序会自动注册 Agent、安装 Windows 服务并设置开机启动。")
	fmt.Println("无需 PowerShell。")

	if err := install(reader, programFilesOverride, programDataOverride); err != nil {
		fmt.Printf("\n安装未完成：%v\n", err)
		fmt.Println("修复问题后可以重新双击本安装程序继续；已完成的注册身份会保留。")
		pause(reader)
		os.Exit(1)
	}

	fmt.Println("\n================================================")
	fmt.Println("SSLGuard Agent 安装完成。")
	fmt.Printf("Windows 服务：%s\n", serviceName)
	fmt.Println("服务已启动（如果这是已有且原本停止的服务，则保留停止状态）。")
	fmt.Println("请在 SSLGuard 管理后台的「资源管理 → 服务器节点」查看心跳状态。")
	fmt.Println("首次连接通常会在一分钟内显示；服务运行不等于中心服务器已连通。")
	fmt.Println("================================================")
	pause(reader)
}

func uninstall(purgeData bool, programFilesOverride, programDataOverride string) error {
	programFiles := programFilesOverride
	if programFiles == "" {
		programFiles = os.Getenv("ProgramFiles")
	}
	programData := programDataOverride
	if programData == "" {
		programData = os.Getenv("ProgramData")
	}
	if programFiles == "" || programData == "" {
		return errors.New("Windows 未提供 ProgramFiles 或 ProgramData 系统目录")
	}
	installDir := filepath.Join(programFiles, "SSLGuard")
	dataDir := filepath.Join(programData, "SSLGuard", "Agent")

	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows Service Control Manager：%w", err)
	}
	service, err := manager.OpenService(serviceName)
	if err != nil && !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		manager.Disconnect()
		return fmt.Errorf("打开现有 Agent 服务：%w", err)
	}
	if service != nil {
		status, statusErr := settledServiceStatus(service, 30*time.Second)
		if statusErr != nil {
			service.Close()
			manager.Disconnect()
			return statusErr
		}
		servicePID := status.ProcessId
		if status.State != svc.Stopped {
			fmt.Println("正在停止 SSLGuard Agent 服务……")
			if _, err := service.Control(svc.Stop); err != nil {
				service.Close()
				manager.Disconnect()
				return fmt.Errorf("停止 Agent 服务：%w", err)
			}
			if err := waitForServiceState(service, svc.Stopped, 30*time.Second); err != nil {
				service.Close()
				manager.Disconnect()
				return err
			}
		}
		if err := waitForProcessExit(servicePID, 15*time.Second); err != nil {
			service.Close()
			manager.Disconnect()
			return fmt.Errorf("等待 Agent 服务进程完全退出：%w", err)
		}
		if err := service.Delete(); err != nil {
			service.Close()
			manager.Disconnect()
			return fmt.Errorf("删除 Agent Windows 服务：%w", err)
		}
		if err := service.Close(); err != nil {
			manager.Disconnect()
			return fmt.Errorf("关闭 Agent 服务句柄：%w", err)
		}
	}
	if err := manager.Disconnect(); err != nil {
		return fmt.Errorf("关闭 Windows Service Control Manager 连接：%w", err)
	}

	if err := removeInstallDirectory(installDir); err != nil {
		return fmt.Errorf("删除 Agent 程序目录：%w", err)
	}
	if purgeData {
		if err := os.RemoveAll(dataDir); err != nil {
			return fmt.Errorf("删除 Agent 身份和配置目录：%w", err)
		}
	} else if regularFileExists(filepath.Join(dataDir, "agent.json")) {
		fmt.Printf("Agent 身份和配置已保留：%s\n", dataDir)
	}
	fmt.Println("LocalMachine 证书存储未被修改，以免删除其他服务共用的证书。")
	return nil
}
func waitForProcessExit(pid uint32, timeout time.Duration) error {
	if pid == 0 {
		return nil
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open Agent service process %d: %w", pid, err)
	}
	defer windows.CloseHandle(handle)
	result, err := windows.WaitForSingleObject(handle, uint32(timeout.Milliseconds()))
	if err != nil {
		return fmt.Errorf("wait for Agent service process %d: %w", pid, err)
	}
	if result != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("Agent service process %d did not exit within %s", pid, timeout)
	}
	return nil
}

func removeInstallDirectory(installDir string) error {
	if _, err := os.Lstat(installDir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	systemRoot := os.Getenv("SystemRoot")
	icacls := "icacls.exe"
	if systemRoot != "" {
		candidate := filepath.Join(systemRoot, "System32", "icacls.exe")
		if regularFileExists(candidate) {
			icacls = candidate
		}
	}
	command := exec.Command(icacls, installDir, "/grant:r",
		"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/T", "/C")
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("grant cleanup permissions for %s: %w: %s",
			installDir, err, strings.TrimSpace(string(output)))
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if err := os.RemoveAll(installDir); err == nil {
			return nil
		} else if time.Now().After(deadline) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func install(reader *bufio.Reader, programFilesOverride, programDataOverride string) error {
	packageDir, err := executableDirectory()
	if err != nil {
		return err
	}
	agentSource := filepath.Join(packageDir, "sslguard-agent.exe")
	updaterSource := filepath.Join(packageDir, "sslguard-agent-updater.exe")
	agentVersion, err := validatePackageFiles(agentSource, updaterSource)
	if err != nil {
		return err
	}

	programFiles := programFilesOverride
	if programFiles == "" {
		programFiles = os.Getenv("ProgramFiles")
	}
	programData := programDataOverride
	if programData == "" {
		programData = os.Getenv("ProgramData")
	}
	if programFiles == "" || programData == "" {
		return errors.New("Windows 未提供 ProgramFiles 或 ProgramData 系统目录")
	}
	installDir := filepath.Join(programFiles, "SSLGuard")
	dataDir := filepath.Join(programData, "SSLGuard", "Agent")
	configPath := filepath.Join(dataDir, "agent.json")
	targetAgent := filepath.Join(installDir, "sslguard-agent.exe")
	targetUpdater := filepath.Join(installDir, "sslguard-agent-updater.exe")

	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("创建 Agent 数据目录：%w", err)
	}

	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows Service Control Manager：%w", err)
	}
	defer manager.Disconnect()

	service, serviceExists, err := openAgentService(manager)
	if err != nil {
		return err
	}
	if service != nil {
		defer service.Close()
	}

	configExists := regularFileExists(configPath)
	if serviceExists && !configExists {
		return fmt.Errorf("检测到 %s 服务，但缺少 %s。为避免覆盖或丢失已有身份，请先检查旧安装目录", serviceName, configPath)
	}

	wasRunning := false
	if serviceExists {
		status, err := settledServiceStatus(service, 30*time.Second)
		if err != nil {
			return err
		}
		wasRunning = status.State == svc.Running
		if wasRunning {
			fmt.Println("\n正在停止现有 Agent 服务以安全替换程序文件……")
			if _, err := service.Control(svc.Stop); err != nil {
				return fmt.Errorf("停止现有 Agent 服务：%w", err)
			}
			if err := waitForServiceState(service, svc.Stopped, 30*time.Second); err != nil {
				return err
			}
		}
	}

	restartExistingOnFailure := serviceExists && wasRunning
	installComplete := false
	defer func() {
		if restartExistingOnFailure && !installComplete {
			if err := startAndWait(service, 30*time.Second); err != nil {
				fmt.Fprintf(os.Stderr, "警告：安装失败后无法自动恢复原 Agent 服务：%v\n", err)
			}
		}
	}()

	if err := protectDataDirectory(dataDir); err != nil {
		return err
	}

	if !configExists {
		fmt.Println("\n首次注册 Agent")
		serverURL, token, name, serverCA, err := collectEnrollmentDetails(reader, packageDir)
		if err != nil {
			return err
		}
		fmt.Println("\n正在通过 HTTPS/mTLS 注册到 SSLGuard 中心服务器……")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		createdConfig, enrollErr := agent.Enroll(ctx, serverURL, token, name, serverCA, dataDir)
		cancel()
		if enrollErr != nil {
			return fmt.Errorf("Agent 注册失败：%w。请检查中心地址、一次性令牌、服务器 CA 证书及网络连接", enrollErr)
		}
		if !samePath(createdConfig, configPath) {
			return fmt.Errorf("Agent 返回了非预期配置路径：%s", createdConfig)
		}
	} else if serviceExists {
		fmt.Printf("\n检测到现有 Agent（版本 %s），将保留注册身份并更新程序文件。\n", agentVersion)
	} else {
		fmt.Println("\n检测到未完成的 Agent 注册配置，将继续安装 Windows 服务并保留现有身份。")
	}

	if err := protectDataDirectory(dataDir); err != nil {
		return err
	}
	if err := os.MkdirAll(installDir, 0755); err != nil {
		return fmt.Errorf("创建程序安装目录：%w", err)
	}
	fmt.Println("正在安装 Agent 程序文件……")
	if err := copyFileAtomic(agentSource, targetAgent); err != nil {
		return fmt.Errorf("安装 Agent 主程序：%w", err)
	}
	if err := copyFileAtomic(updaterSource, targetUpdater); err != nil {
		return fmt.Errorf("安装 Agent 更新与回滚组件：%w", err)
	}

	if service == nil {
		fmt.Println("正在注册 Windows 后台服务……")
		service, err = manager.CreateService(serviceName, targetAgent, mgr.Config{
			DisplayName:      serviceDisplayName,
			Description:      "SSLGuard certificate management Agent",
			StartType:        mgr.StartAutomatic,
			ErrorControl:     mgr.ErrorNormal,
			ServiceStartName: "LocalSystem",
		}, "run", "--config", configPath)
		if err != nil {
			return fmt.Errorf("创建 Windows 服务：%w", err)
		}
		defer service.Close()
	} else {
		config, err := service.Config()
		if err != nil {
			return fmt.Errorf("读取现有 Windows 服务配置：%w", err)
		}
		config.BinaryPathName = syscall.EscapeArg(targetAgent) + " run --config " + syscall.EscapeArg(configPath)
		config.DisplayName = serviceDisplayName
		config.Description = "SSLGuard certificate management Agent"
		config.StartType = mgr.StartAutomatic
		config.ServiceStartName = "LocalSystem"
		if err := service.UpdateConfig(config); err != nil {
			return fmt.Errorf("更新 Windows 服务配置：%w", err)
		}
	}

	recoveryCommand := syscall.EscapeArg(targetUpdater) + " rollback"
	if err := service.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.RunCommand, Delay: time.Second}}, 60); err != nil {
		return fmt.Errorf("配置 Agent 更新失败回滚：%w", err)
	}
	if err := service.SetRecoveryCommand(recoveryCommand); err != nil {
		return fmt.Errorf("配置 Agent 回滚命令：%w", err)
	}
	if err := service.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("启用 Agent 服务失败恢复：%w", err)
	}

	if !serviceExists || wasRunning {
		fmt.Println("正在启动 SSLGuard Agent 服务……")
		if err := startAndWait(service, 30*time.Second); err != nil {
			return err
		}
	}
	installComplete = true
	return nil
}

func collectEnrollmentDetails(reader *bufio.Reader, packageDir string) (string, string, string, string, error) {
	fmt.Println("请输入 SSLGuard 中心管理服务器的 HTTPS 地址。")
	serverURL, err := readLine(reader, "中心服务器地址（例如 https://sslguard.example.com:8443）：", "")
	if err != nil {
		return "", "", "", "", err
	}
	serverURL, err = normalizeServerURL(serverURL)
	if err != nil {
		return "", "", "", "", err
	}

	token, err := readSecret(reader, "一次性注册令牌（输入时不显示）：")
	if err != nil {
		return "", "", "", "", err
	}
	if token == "" {
		return "", "", "", "", errors.New("一次性注册令牌不能为空")
	}

	defaultName, _ := os.Hostname()
	if strings.TrimSpace(defaultName) == "" {
		defaultName = "windows-agent"
	}
	name, err := readLine(reader, "服务器显示名称 ["+defaultName+"]：", defaultName)
	if err != nil {
		return "", "", "", "", err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
		return "", "", "", "", errors.New("服务器显示名称不能为空、不能超过 128 个字符，也不能包含换行符")
	}

	defaultCA := ""
	candidateCA := filepath.Join(packageDir, "agent-ca.crt")
	if regularFileExists(candidateCA) {
		defaultCA = candidateCA
	}
	serverCA, err := readLine(reader, "中心服务器 CA 证书路径（使用正规受信任 TLS 证书时留空） ["+defaultCA+"]：", defaultCA)
	if err != nil {
		return "", "", "", "", err
	}
	serverCA = strings.Trim(strings.TrimSpace(serverCA), "\"")
	if serverCA != "" {
		if !filepath.IsAbs(serverCA) {
			serverCA = filepath.Join(packageDir, serverCA)
		}
		absoluteCA, absErr := filepath.Abs(serverCA)
		if absErr != nil {
			return "", "", "", "", absErr
		}
		serverCA = absoluteCA
		if !regularFileExists(serverCA) {
			return "", "", "", "", fmt.Errorf("找不到中心服务器 CA 证书：%s", serverCA)
		}
	}
	return serverURL, token, name, serverCA, nil
}

func normalizeServerURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("中心服务器地址必须是纯 HTTPS 地址，例如 https://sslguard.example.com:8443，不能包含路径、账号或查询参数")
	}
	return strings.TrimRight(value, "/"), nil
}

func validatePackage() (string, error) {
	dir, err := executableDirectory()
	if err != nil {
		return "", err
	}
	return validatePackageFiles(filepath.Join(dir, "sslguard-agent.exe"), filepath.Join(dir, "sslguard-agent-updater.exe"))
}

func validatePackageFiles(agentPath, updaterPath string) (string, error) {
	info, err := os.Stat(updaterPath)
	if err != nil {
		return "", fmt.Errorf("安装包缺少 sslguard-agent-updater.exe：%w。请下载并完整解压 Windows AMD64 安装包", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return "", errors.New("sslguard-agent-updater.exe 不是有效文件")
	}
	output, err := exec.Command(agentPath, "version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("无法运行安装包中的 sslguard-agent.exe version：%w：%s", err, strings.TrimSpace(string(output)))
	}
	versionLine := strings.TrimSpace(string(output))
	if !strings.HasPrefix(versionLine, "SSLGuard Agent ") {
		return "", fmt.Errorf("Agent 主程序版本信息不正确：%s", versionLine)
	}
	return strings.TrimPrefix(versionLine, "SSLGuard Agent "), nil
}

func executableDirectory() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("定位安装程序：%w", err)
	}
	return filepath.Dir(executable), nil
}

func openAgentService(manager *mgr.Mgr) (*mgr.Service, bool, error) {
	service, err := manager.OpenService(serviceName)
	if err == nil {
		return service, true, nil
	}
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil, false, nil
	}
	return nil, false, fmt.Errorf("检查现有 Agent 服务：%w", err)
}

func settledServiceStatus(service *mgr.Service, timeout time.Duration) (svc.Status, error) {
	deadline := time.Now().Add(timeout)
	for {
		status, err := service.Query()
		if err != nil {
			return svc.Status{}, fmt.Errorf("读取 Agent 服务状态：%w", err)
		}
		if status.State == svc.Running || status.State == svc.Stopped {
			return status, nil
		}
		if time.Now().After(deadline) {
			return svc.Status{}, errors.New("现有 Agent 服务仍处于启动或停止过渡状态，请稍后重新运行安装程序")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func waitForServiceState(service *mgr.Service, expected svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("读取 Agent 服务状态：%w", err)
		}
		if status.State == expected {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待 Agent 服务状态 %v 超时；当前状态为 %v（Win32ExitCode=%d，ServiceSpecificExitCode=%d）",
				expected, status.State, status.Win32ExitCode, status.ServiceSpecificExitCode)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func startAndWait(service *mgr.Service, timeout time.Duration) error {
	if err := service.Start(); err != nil {
		status, queryErr := service.Query()
		if queryErr != nil || status.State != svc.Running {
			return fmt.Errorf("启动 SSLGuard Agent 服务：%w", err)
		}
	}
	if err := waitForServiceState(service, svc.Running, timeout); err != nil {
		return err
	}
	return nil
}

func protectDataDirectory(dataDir string) error {
	systemRoot := os.Getenv("SystemRoot")
	icacls := "icacls.exe"
	if systemRoot != "" {
		candidate := filepath.Join(systemRoot, "System32", "icacls.exe")
		if regularFileExists(candidate) {
			icacls = candidate
		}
	}

	// Lock down the root and make its permissions inheritable by all children.
	rootArgs := []string{
		dataDir, "/inheritance:r", "/grant:r",
		"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
	}
	output, err := exec.Command(icacls, rootArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("protect Agent identity directory ACL for %s: %w: %s",
			dataDir, err, strings.TrimSpace(string(output)))
	}

	// Existing files may have protected ACLs from an earlier installer. Reset
	// only the children so they inherit the restricted SYSTEM/Admin ACL above.
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return fmt.Errorf("inspect Agent identity directory %s: %w", dataDir, err)
	}
	if len(entries) == 0 {
		return nil
	}
	childArgs := []string{
		filepath.Join(dataDir, "*"), "/reset", "/T", "/C",
	}
	output, err = exec.Command(icacls, childArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("reset Agent identity child ACLs under %s: %w: %s",
			dataDir, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func copyFileAtomic(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()

	output, err := os.CreateTemp(filepath.Dir(destination), filepath.Base(destination)+".*.new")
	if err != nil {
		return fmt.Errorf("create temporary file for %s: %w", destination, err)
	}
	tempPath := output.Name()
	_, copyErr := io.Copy(output, input)
	if copyErr == nil {
		copyErr = output.Sync()
	}
	if copyErr == nil {
		copyErr = output.Chmod(0755)
	}
	closeErr := output.Close()
	if copyErr != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("write temporary file for %s: %w", destination, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("close temporary file for %s: %w", destination, closeErr)
	}
	from, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("encode temporary path %s: %w", tempPath, err)
	}
	to, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("encode destination path %s: %w", destination, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.ERROR_LOCK_VIOLATION) &&
			!errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			_ = os.Remove(tempPath)
			return fmt.Errorf("replace %s: %w", destination, err)
		}
		if time.Now().After(deadline) {
			_ = os.Remove(tempPath)
			return fmt.Errorf("replace %s after waiting for a file lock: %w", destination, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func regularFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

func samePath(left, right string) bool {
	leftAbs, leftErr := filepath.Abs(left)
	rightAbs, rightErr := filepath.Abs(right)
	return leftErr == nil && rightErr == nil && strings.EqualFold(filepath.Clean(leftAbs), filepath.Clean(rightAbs))
}

func readLine(reader *bufio.Reader, prompt, defaultValue string) (string, error) {
	fmt.Print(prompt)
	value, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		value = defaultValue
	}
	return value, nil
}

func readSecret(reader *bufio.Reader, prompt string) (string, error) {
	fmt.Print(prompt)
	var oldMode uint32
	consoleModeChanged := windows.GetConsoleMode(windows.Stdin, &oldMode) == nil
	if consoleModeChanged {
		_ = windows.SetConsoleMode(windows.Stdin, oldMode&^windows.ENABLE_ECHO_INPUT)
		defer windows.SetConsoleMode(windows.Stdin, oldMode)
	}
	value, err := reader.ReadString('\n')
	fmt.Println()
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(value), nil
}

func isAdministrator() (bool, error) {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, err
	}
	return windows.GetCurrentProcessToken().IsMember(adminSID)
}

func relaunchElevated(args []string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	workingDir, err := os.Getwd()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return err
	}
	directory, err := windows.UTF16PtrFromString(workingDir)
	if err != nil {
		return err
	}
	parameters := ""
	for i, arg := range args {
		if i > 0 {
			parameters += " "
		}
		parameters += syscall.EscapeArg(arg)
	}
	var parameterPtr *uint16
	if parameters != "" {
		parameterPtr, err = windows.UTF16PtrFromString(parameters)
		if err != nil {
			return err
		}
	}
	return windows.ShellExecute(0, verb, file, parameterPtr, directory, 1)
}

func pause(reader *bufio.Reader) {
	fmt.Print("\n按 Enter 键关闭此窗口……")
	_, _ = reader.ReadString('\n')
}
