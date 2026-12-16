//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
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
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "--version":
			fmt.Printf("SSLGuard Agent Setup %s\\n", setupVersion)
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

	elevated, err := isAdministrator()
	if err != nil {
		showSetupMessage("无法检查 Windows 管理员权限："+err.Error(), true)
		return
	}
	if !elevated {
		if err := relaunchElevated(); err != nil {
			showSetupMessage("安装需要管理员权限，且无法启动 UAC 提权："+err.Error(), true)
		}
		return
	}
	if err := runSetupGUI(); err != nil {
		showSetupMessage("无法启动 SSLGuard Agent 安装界面："+err.Error(), true)
	}
}

func install(serverURL, token, name, serverCA string) error {
	packageDir, err := executableDirectory()
	if err != nil {
		return err
	}
	agentSource := filepath.Join(packageDir, "sslguard-agent.exe")
	updaterSource := filepath.Join(packageDir, "sslguard-agent-updater.exe")
	_, err = validatePackageFiles(agentSource, updaterSource)
	if err != nil {
		return err
	}

	programFiles := os.Getenv("ProgramFiles")
	programData := os.Getenv("ProgramData")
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
	if err := protectDataDirectory(dataDir); err != nil {
		return err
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
				}
		}
	}()

	if !configExists {
		serverURL, err = normalizeServerURL(serverURL)
		if err != nil {
			return err
		}
		if strings.TrimSpace(token) == "" {
			return errors.New("一次性注册令牌不能为空")
		}
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 128 || strings.ContainsAny(name, "\\r\\n\\x00") {
			return errors.New("服务器显示名称不能为空、不能超过 128 个字符，也不能包含换行符")
		}
		serverCA = strings.Trim(strings.TrimSpace(serverCA), "\\\"")
		if serverCA != "" {
			if !filepath.IsAbs(serverCA) {
				serverCA = filepath.Join(packageDir, serverCA)
			}
			serverCA, err = filepath.Abs(serverCA)
			if err != nil {
				return err
			}
			if !regularFileExists(serverCA) {
				return fmt.Errorf("找不到中心服务器 CA 证书：%s", serverCA)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		createdConfig, enrollErr := agent.Enroll(ctx, serverURL, token, name, serverCA, dataDir)
		cancel()
		if enrollErr != nil {
			return fmt.Errorf("Agent 注册失败：%w。请检查中心地址、一次性令牌、服务器 CA 证书及网络连接", enrollErr)
		}
		if !samePath(createdConfig, configPath) {
			return fmt.Errorf("Agent 返回了非预期配置路径：%s", createdConfig)
		}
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
		if err := startAndWait(service, 30*time.Second); err != nil {
			return err
		}
	}
	installComplete = true
	return nil
}

func normalizeServerURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("中心服务器地址必须是纯 HTTPS 地址，例如 https://sslguard.example.com:8443，不能包含路径、账号或查询参数")
	}
	return strings.TrimRight(value, "/"), nil
}

func checkControlCenterConnectivity(serverURL string) error {
	parsed, err := url.Parse(serverURL)
	if err != nil {
		return fmt.Errorf("解析中心服务器地址失败：%w", err)
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	address := net.JoinHostPort(parsed.Hostname(), port)
	connection, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return fmt.Errorf("中心服务器 %s 拒绝了 TCP 连接。请确认 SSLGuard Server 正在运行，并监听 0.0.0.0:%s 或服务器局域网 IP；默认 127.0.0.1:%s 只允许服务器本机访问。同时检查服务器防火墙是否允许 TCP %s 入站。原始错误：%w", address, port, port, port, err)
		}
		return fmt.Errorf("无法连接中心服务器 %s：请检查网络、防火墙和服务器监听地址。原始错误：%w", address, err)
	}
	_ = connection.Close()
	return nil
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
			return fmt.Errorf("等待 Agent 服务状态 %v 超时；当前状态为 %v", expected, status.State)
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
	command := exec.Command(icacls, dataDir, "/inheritance:r", "/grant:r",
		"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/T", "/C")
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("保护 Agent 身份目录 ACL 失败：%w：%s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func copyFileAtomic(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()

	tempPath := destination + ".new"
	_ = os.Remove(tempPath)
	output, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	if copyErr == nil {
		copyErr = output.Sync()
	}
	closeErr := output.Close()
	if copyErr != nil {
		_ = os.Remove(tempPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tempPath)
		return closeErr
	}
	from, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	to, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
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

func isAdministrator() (bool, error) {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, err
	}
	return windows.GetCurrentProcessToken().IsMember(adminSID)
}

func relaunchElevated() error {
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
	return windows.ShellExecute(0, verb, file, nil, directory, 1)
}

func pause(reader *bufio.Reader) {
	fmt.Print("\n按 Enter 键关闭此窗口……")
	_, _ = reader.ReadString('\n')
}
