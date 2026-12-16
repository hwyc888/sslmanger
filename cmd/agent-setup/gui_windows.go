//go:build windows

package main

import (
	"bufio"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	guiWindowClass = "SSLGuardAgentSetupWindow"
	guiIDServer    = 1001
	guiIDToken     = 1002
	guiIDName      = 1003
	guiIDCA        = 1004
	guiIDInstall   = 1005
	guiIDCancel    = 1006

	guiWMCommand  = 0x0111
	guiWMDestroy  = 0x0002
	guiWSOverlapped = 0x00CF0000
	guiWSChild      = 0x40000000
	guiWSVisible    = 0x10000000
	guiWSBorder     = 0x00800000
	guiESAutoHScroll = 0x0080
	guiESPassword    = 0x0020
	guiBSDefPushButton = 0x00000001
	guiSWShow = 5
	guiMBOK = 0x00000000
	guiMBIconError = 0x00000010
	guiMBIconInfo = 0x00000040
)

type guiPoint struct { X, Y int32 }
type guiMessage struct {
	HWnd uintptr
	Message uint32
	WParam uintptr
	LParam uintptr
	Time uint32
	Point guiPoint
	Private uint32
}
type guiWindowClassEx struct {
	Size uint32
	Style uint32
	WndProc uintptr
	ClsExtra int32
	WndExtra int32
	Instance uintptr
	Icon uintptr
	Cursor uintptr
	Background uintptr
	MenuName *uint16
	ClassName *uint16
	SmallIcon uintptr
}

var (
	guiUser32 = syscall.NewLazyDLL("user32.dll")
	guiKernel32 = syscall.NewLazyDLL("kernel32.dll")
	guiRegisterClass = guiUser32.NewProc("RegisterClassExW")
	guiCreateWindow = guiUser32.NewProc("CreateWindowExW")
	guiDefWindowProc = guiUser32.NewProc("DefWindowProcW")
	guiShowWindow = guiUser32.NewProc("ShowWindow")
	guiUpdateWindow = guiUser32.NewProc("UpdateWindow")
	guiGetMessage = guiUser32.NewProc("GetMessageW")
	guiTranslateMessage = guiUser32.NewProc("TranslateMessage")
	guiDispatchMessage = guiUser32.NewProc("DispatchMessageW")
	guiPostQuitMessage = guiUser32.NewProc("PostQuitMessage")
	guiGetWindowText = guiUser32.NewProc("GetWindowTextW")
	guiSetWindowText = guiUser32.NewProc("SetWindowTextW")
	guiMessageBox = guiUser32.NewProc("MessageBoxW")
	guiSetFocus = guiUser32.NewProc("SetFocus")
	guiGetModuleHandle = guiKernel32.NewProc("GetModuleHandleW")
	guiWndProcCallback = syscall.NewCallback(agentSetupWindowProc)
	guiFields = map[uintptr]uintptr{}
	guiInstallResult error
	guiInstallDone bool
)

func runGUI() {
	elevated, err := isAdministrator()
	if err != nil {
		showSetupMessage("无法检查 Windows 管理员权限："+err.Error(), true)
		return
	}
	if !elevated {
		if err := relaunchElevated(); err != nil {
			showSetupMessage("安装需要管理员权限，无法启动 UAC 提权："+err.Error(), true)
		}
		return
	}

	instance, _, _ := guiGetModuleHandle.Call(0)
	className, _ := syscall.UTF16PtrFromString(guiWindowClass)
	title, _ := syscall.UTF16PtrFromString("SSLGuard Agent 安装向导")
	background := uintptr(6) // COLOR_WINDOW + 1
	class := guiWindowClassEx{
		Size: uint32(unsafe.Sizeof(guiWindowClassEx{})),
		WndProc: guiWndProcCallback,
		Instance: instance,
		Background: background,
		ClassName: className,
	}
	if atom, _, callErr := guiRegisterClass.Call(uintptr(unsafe.Pointer(&class))); atom == 0 {
		showSetupMessage("无法创建安装窗口："+callErr.Error(), true)
		return
	}

	windowTitle, _ := syscall.UTF16PtrFromString("SSLGuard Agent 安装向导")
	hwnd, _, callErr := guiCreateWindow.Call(
		0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(windowTitle)),
		guiWSOverlapped|guiWSVisible, 0x80000000, 0x80000000, 560, 390,
		0, 0, instance, 0,
	)
	if hwnd == 0 {
		showSetupMessage("无法打开安装窗口："+callErr.Error(), true)
		return
	}
	createSetupControls(hwnd, instance)
	guiShowWindow.Call(hwnd, guiSWShow)
	guiUpdateWindow.Call(hwnd)

	var message guiMessage
	for {
		result, _, _ := guiGetMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if int32(result) <= 0 { break }
		guiTranslateMessage.Call(uintptr(unsafe.Pointer(&message)))
		guiDispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
	if guiInstallDone {
		if guiInstallResult != nil {
			showSetupMessage("安装未完成：\n"+guiInstallResult.Error()+"\n\n修复问题后可重新运行安装程序；已完成的注册身份会保留。", true)
		} else {
			showSetupMessage("SSLGuard Agent 安装完成。\n\nWindows 服务：SSLGuardAgent\n服务已启动。请在 SSLGuard 管理后台「资源管理 → 服务器节点」查看心跳状态。", false)
		}
	}
}

func createSetupControls(parent, instance uintptr) {
	createControl(parent, instance, "STATIC", "首次注册 SSLGuard Agent", 20, 16, 500, 28, 0, 0)
	createControl(parent, instance, "STATIC", "中心服务器 HTTPS 地址", 20, 58, 190, 22, 0, 0)
	guiFields[guiIDServer] = createControl(parent, instance, "EDIT", "https://", 210, 54, 310, 26, guiWSBorder|guiESAutoHScroll, guiIDServer)
	createControl(parent, instance, "STATIC", "一次性注册令牌", 20, 98, 190, 22, 0, 0)
	guiFields[guiIDToken] = createControl(parent, instance, "EDIT", "", 210, 94, 310, 26, guiWSBorder|guiESAutoHScroll|guiESPassword, guiIDToken)
	createControl(parent, instance, "STATIC", "Agent 显示名称", 20, 138, 190, 22, 0, 0)
	name, _ := syscall.UTF16PtrFromString(defaultAgentDisplayName())
	guiFields[guiIDName] = createControl(parent, instance, "EDIT", syscall.UTF16ToString(unsafe.Slice(name, 256)), 210, 134, 310, 26, guiWSBorder|guiESAutoHScroll, guiIDName)
	createControl(parent, instance, "STATIC", "中心服务器 CA 证书（可选）", 20, 178, 190, 22, 0, 0)
	guiFields[guiIDCA] = createControl(parent, instance, "EDIT", "", 210, 174, 310, 26, guiWSBorder|guiESAutoHScroll, guiIDCA)
	createControl(parent, instance, "STATIC", "使用内置 TLS 证书时，请填写管理员提供并核验过的 agent-ca.crt 路径。\n使用正规受信任 TLS 证书时可留空。", 20, 214, 500, 42, 0, 0)
	createControl(parent, instance, "BUTTON", "开始注册并安装", 300, 292, 140, 34, guiBSDefPushButton, guiIDInstall)
	createControl(parent, instance, "BUTTON", "取消", 450, 292, 70, 34, 0, guiIDCancel)
}

func createControl(parent, instance uintptr, class, text string, x, y, width, height int, style uint32, id uintptr) uintptr {
	classPtr, _ := syscall.UTF16PtrFromString(class)
	textPtr, _ := syscall.UTF16PtrFromString(text)
	hwnd, _, _ := guiCreateWindow.Call(
		0, uintptr(unsafe.Pointer(classPtr)), uintptr(unsafe.Pointer(textPtr)),
		uintptr(guiWSChild|guiWSVisible|style), uintptr(x), uintptr(y), uintptr(width), uintptr(height),
		parent, id, instance, 0,
	)
	return hwnd
}

func agentSetupWindowProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case guiWMCommand:
		id := wParam & 0xffff
		switch id {
		case guiIDCancel:
			guiPostQuitMessage.Call(0)
			return 0
		case guiIDInstall:
			if guiInstallDone { return 0 }
			serverURL := getControlText(guiFields[guiIDServer])
			token := getControlText(guiFields[guiIDToken])
			name := getControlText(guiFields[guiIDName])
			ca := getControlText(guiFields[guiIDCA])
			if _, err := normalizeServerURL(serverURL); err != nil {
				showSetupMessage(err.Error(), true)
				guiSetFocus.Call(guiFields[guiIDServer])
				return 0
			}
			if strings.TrimSpace(token) == "" {
				showSetupMessage("一次性注册令牌不能为空。", true)
				guiSetFocus.Call(guiFields[guiIDToken])
				return 0
			}
			if strings.TrimSpace(name) == "" || len(name) > 128 {
				showSetupMessage("Agent 显示名称不能为空且不能超过 128 个字符。", true)
				guiSetFocus.Call(guiFields[guiIDName])
				return 0
			}
			for _, field := range guiFields { enableControl(field, false) }
			guiSetWindowText.Call(hwnd, uintptr(unsafe.Pointer(mustUTF16("SSLGuard Agent 正在注册和安装…"))))
			guiInstallDone = true
			reader := bufio.NewReader(strings.NewReader(strings.Join([]string{
				serverURL, token, name, ca, "",
			}, "\n")))
			guiInstallResult = install(reader)
			guiPostQuitMessage.Call(0)
			return 0
		}
	case guiWMDestroy:
		guiPostQuitMessage.Call(0)
		return 0
	}
	result, _, _ := guiDefWindowProc.Call(hwnd, uintptr(message), wParam, lParam)
	return result
}

func getControlText(hwnd uintptr) string {
	length, _, _ := guiUser32.NewProc("GetWindowTextLengthW").Call(hwnd)
	buffer := make([]uint16, int(length)+1)
	guiGetWindowText.Call(hwnd, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	return syscall.UTF16ToString(buffer)
}

func enableControl(hwnd uintptr, enabled bool) {
	guiUser32.NewProc("EnableWindow").Call(hwnd, boolToUintptr(enabled))
}

func boolToUintptr(value bool) uintptr {
	if value { return 1 }
	return 0
}

func mustUTF16(value string) *uint16 {
	result, _ := syscall.UTF16PtrFromString(value)
	return result
}

func defaultAgentDisplayName() string {
	name, err := windows.ComputerName()
	if err != nil || strings.TrimSpace(name) == "" { return "windows-agent" }
	return name
}

func showSetupMessage(message string, isError bool) {
	textPtr, _ := syscall.UTF16PtrFromString(message)
	titlePtr, _ := syscall.UTF16PtrFromString("SSLGuard Agent")
	flags := uintptr(guiMBOK|guiMBIconInfo)
	if isError { flags = guiMBOK|guiMBIconError }
	guiMessageBox.Call(0, uintptr(unsafe.Pointer(textPtr)), uintptr(unsafe.Pointer(titlePtr)), flags)
}

func init() {
	_ = fmt.Sprintf
}
