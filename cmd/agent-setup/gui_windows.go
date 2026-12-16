//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsTabStop          = 0x00010000
	wsBorder           = 0x00800000
	wsExClientEdge     = 0x00000200
	esAutoHScroll      = 0x0080
	esPassword         = 0x0020
	bsPushButton       = 0x00000000
	wmCommand          = 0x0111
	wmClose            = 0x0010
	wmDestroy          = 0x0002
	wmSetFont          = 0x0030
	wmAppInstallDone   = 0x8001
	swShow             = 5
	mbOK               = 0x00000000
	mbIconError        = 0x00000010
	mbIconInformation  = 0x00000040
	ofnFileMustExist   = 0x00001000
	ofnPathMustExist   = 0x00000800
	ofnNoChangeDir     = 0x00000008
)

const (
	setupClassName = "SSLGuardAgentSetupWindow"
	setupWindowTitle = "SSLGuard Agent 安装向导"
	setupInstallID = 1001
	setupBrowseID = 1002
	setupCloseID = 1003
)

var (
	user32DLL = syscall.NewLazyDLL("user32.dll")
	kernel32DLL = syscall.NewLazyDLL("kernel32.dll")
	comdlg32DLL = syscall.NewLazyDLL("comdlg32.dll")

	procRegisterClassExW = user32DLL.NewProc("RegisterClassExW")
	procCreateWindowExW = user32DLL.NewProc("CreateWindowExW")
	procDefWindowProcW = user32DLL.NewProc("DefWindowProcW")
	procGetMessageW = user32DLL.NewProc("GetMessageW")
	procTranslateMessage = user32DLL.NewProc("TranslateMessage")
	procDispatchMessageW = user32DLL.NewProc("DispatchMessageW")
	procShowWindow = user32DLL.NewProc("ShowWindow")
	procUpdateWindow = user32DLL.NewProc("UpdateWindow")
	procLoadCursorW = user32DLL.NewProc("LoadCursorW")
	procGetStockObject = user32DLL.NewProc("GetStockObject")
	procSetWindowTextW = user32DLL.NewProc("SetWindowTextW")
	procGetWindowTextLengthW = user32DLL.NewProc("GetWindowTextLengthW")
	procGetWindowTextW = user32DLL.NewProc("GetWindowTextW")
	procEnableWindow = user32DLL.NewProc("EnableWindow")
	procSendMessageW = user32DLL.NewProc("SendMessageW")
	procDestroyWindow = user32DLL.NewProc("DestroyWindow")
	procPostQuitMessage = user32DLL.NewProc("PostQuitMessage")
	procPostMessageW = user32DLL.NewProc("PostMessageW")
	procMessageBoxW = user32DLL.NewProc("MessageBoxW")
	procGetModuleHandleW = kernel32DLL.NewProc("GetModuleHandleW")
	procGetOpenFileNameW = comdlg32DLL.NewProc("GetOpenFileNameW")
)

type setupPoint struct {
	X int32
	Y int32
}

type setupMessage struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      setupPoint
}

type setupWindowClass struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSmall  uintptr
}

type setupOpenFileName struct {
	StructSize      uint32
	Owner           uintptr
	Instance        uintptr
	Filter          *uint16
	CustomFilter    *uint16
	MaxCustomFilter uint32
	FilterIndex     uint32
	File            *uint16
	MaxFile         uint32
	FileTitle       *uint16
	MaxFileTitle    uint32
	InitialDir      *uint16
	Title           *uint16
	Flags           uint32
	FileOffset      uint16
	FileExtension   uint16
	DefaultExt      *uint16
	CustomData      uintptr
	Hook            uintptr
	TemplateName    *uint16
	Reserved        unsafe.Pointer
	Reserved2       uint32
	FlagsEx         uint32
}

type setupGUI struct {
	window       uintptr
	serverURL    uintptr
	token        uintptr
	name         uintptr
	serverCA     uintptr
	status       uintptr
	install      uintptr
	close        uintptr
	font         uintptr
	instance     uintptr
	existing     bool
	mu           sync.Mutex
	busy         bool
	installError error
}

var activeSetupGUI *setupGUI

func runSetupGUI() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	instance, _, callErr := procGetModuleHandleW.Call(0)
	if instance == 0 {
		return callErr
	}
	className, err := windows.UTF16PtrFromString(setupClassName)
	if err != nil {
		return err
	}
	cursor, _, _ := procLoadCursorW.Call(0, 32512)
	background, _, _ := procGetStockObject.Call(0)
	windowClass := setupWindowClass{
		Size:       uint32(unsafe.Sizeof(setupWindowClass{})),
		Style:      0x0001 | 0x0002,
		WndProc:    syscall.NewCallback(setupWindowProc),
		Instance:   instance,
		Cursor:     cursor,
		Background: background,
		ClassName:  className,
	}
	if atom, _, registerErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&windowClass))); atom == 0 {
		if registerErr != syscall.Errno(1410) {
			return fmt.Errorf("注册 Windows 安装窗口失败：%w", registerErr)
		}
	}

	title, _ := windows.UTF16PtrFromString(setupWindowTitle)
	window, _, createErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		wsOverlappedWindow,
		100, 100, 760, 560,
		0, 0, instance, 0,
	)
	if window == 0 {
		return fmt.Errorf("创建 Windows 安装窗口失败：%w", createErr)
	}

	state := &setupGUI{window: window, instance: instance}
	activeSetupGUI = state
	if err := state.createControls(); err != nil {
		procDestroyWindow.Call(window)
		activeSetupGUI = nil
		return err
	}
	procShowWindow.Call(window, swShow)
	procUpdateWindow.Call(window)

	var message setupMessage
	for {
		result, _, getErr := procGetMessageW.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		switch int32(result) {
		case -1:
			procDestroyWindow.Call(window)
			activeSetupGUI = nil
			return fmt.Errorf("读取 Windows 窗口消息失败：%w", getErr)
		case 0:
			activeSetupGUI = nil
			return nil
		default:
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&message)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&message)))
		}
	}
}

func (g *setupGUI) createControls() error {
	g.font, _, _ = procGetStockObject.Call(17)
	create := func(class, text string, style uintptr, x, y, width, height int32, id uintptr, exStyle uintptr) (uintptr, error) {
		classPtr, err := windows.UTF16PtrFromString(class)
		if err != nil {
			return 0, err
		}
		textPtr, err := windows.UTF16PtrFromString(text)
		if err != nil {
			return 0, err
		}
		handle, _, callErr := procCreateWindowExW.Call(
			exStyle,
			uintptr(unsafe.Pointer(classPtr)),
			uintptr(unsafe.Pointer(textPtr)),
			style|wsChild|wsVisible,
			uintptr(x), uintptr(y), uintptr(width), uintptr(height),
			g.window, id, g.instance, 0,
		)
		if handle == 0 {
			return 0, fmt.Errorf("创建安装界面控件失败：%w", callErr)
		}
		procSendMessageW.Call(handle, wmSetFont, g.font, 1)
		return handle, nil
	}
	label := func(text string, y int32) error {
		_, err := create("STATIC", text, 0, 28, y, 690, 22, 0, 0)
		return err
	}
	edit := func(text string, y int32, password bool) (uintptr, error) {
		style := uintptr(esAutoHScroll | wsTabStop | wsBorder)
		if password {
			style |= esPassword
		}
		return create("EDIT", text, style, 28, y, 690, 28, 0, wsExClientEdge)
	}

	if err := label("安装并注册 SSLGuard Agent，使本机成为可远程管理的服务器节点。", 22); err != nil {
		return err
	}
	if err := label("中心服务器 HTTPS 地址", 62); err != nil {
		return err
	}
	if g.serverURL, err = edit("", 84, false); err != nil {
		return err
	}
	if err := label("一次性注册令牌（输入时隐藏，15 分钟内有效）", 124); err != nil {
		return err
	}
	if g.token, err = edit("", 146, true); err != nil {
		return err
	}
	defaultName, _ := os.Hostname()
	if strings.TrimSpace(defaultName) == "" {
		defaultName = "windows-agent"
	}
	if err := label("服务器显示名称", 186); err != nil {
		return err
	}
	if g.name, err = edit(defaultName, 208, false); err != nil {
		return err
	}
	if err := label("中心服务器 CA 证书（公有可信证书可留空；自签名证书请提供已核验的 agent-ca.crt）", 248); err != nil {
		return err
	}
	caWidth := int32(565)
	if g.serverCA, err = create("EDIT", "", esAutoHScroll|wsTabStop|wsBorder, 28, 270, caWidth, 28, 0, wsExClientEdge); err != nil {
		return err
	}
	if _, err = create("BUTTON", "浏览...", wsTabStop|bsPushButton, 606, 270, 112, 28, setupBrowseID, 0); err != nil {
		return err
	}
	if g.status, err = create("STATIC", "准备就绪。请填写中心服务器地址和一次性注册令牌。", 0, 28, 324, 690, 72, 0, 0); err != nil {
		return err
	}
	if g.install, err = create("BUTTON", "安装并注册", wsTabStop|bsPushButton, 470, 445, 120, 34, setupInstallID, 0); err != nil {
		return err
	}
	if g.close, err = create("BUTTON", "取消", wsTabStop|bsPushButton, 598, 445, 120, 34, setupCloseID, 0); err != nil {
		return err
	}

	packageDir, _ := executableDirectory()
	defaultCA := filepath.Join(packageDir, "agent-ca.crt")
	if regularFileExists(defaultCA) {
		setSetupText(g.serverCA, defaultCA)
	}

	programData := os.Getenv("ProgramData")
	configPath := filepath.Join(programData, "SSLGuard", "Agent", "agent.json")
	g.existing = programData != "" && regularFileExists(configPath)
	if g.existing {
		for _, control := range []uintptr{g.serverURL, g.token, g.name, g.serverCA} {
			procEnableWindow.Call(control, 0)
		}
		setSetupText(g.status, "检测到已注册的 Agent 身份。安装程序将保留原有 mTLS 身份并升级或修复服务，无需再次生成注册令牌。")
		setSetupText(g.install, "升级 / 修复")
	}
	return nil
}

func setupWindowProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	state := activeSetupGUI
	switch message {
	case wmCommand:
		if state == nil {
			break
		}
		switch uint16(wParam & 0xffff) {
		case setupInstallID:
			state.beginInstall()
			return 0
		case setupBrowseID:
			state.browseServerCA()
			return 0
		case setupCloseID:
			state.mu.Lock()
			busy := state.busy
			state.mu.Unlock()
			if busy {
				showSetupMessage("安装正在执行，请等待完成后再关闭窗口。", false)
				return 0
			}
			procDestroyWindow.Call(hwnd)
			return 0
		}
	case wmAppInstallDone:
		if state != nil {
			state.mu.Lock()
			err := state.installError
			state.busy = false
			state.mu.Unlock()
			procEnableWindow.Call(state.install, 1)
			procEnableWindow.Call(state.close, 1)
			if err != nil {
				setSetupText(state.status, "安装未完成：\r\n"+err.Error()+"\r\n修复问题后可以重新点击安装；已完成的注册身份会保留。")
				showSetupMessage(err.Error(), true)
			} else {
				state.existing = true
				setSetupText(state.status, "安装完成。Windows 服务 SSLGuardAgent 已安装并启动（原本停止的服务会保留停止状态）。请返回 SSLGuard 管理后台的「资源管理 → 服务器节点」查看首次心跳。")
				setSetupText(state.install, "安装完成")
				procEnableWindow.Call(state.install, 0)
				setSetupText(state.close, "完成")
			}
		}
		return 0
	case wmClose:
		if state != nil {
			state.mu.Lock()
			busy := state.busy
			state.mu.Unlock()
			if busy {
				showSetupMessage("安装正在执行，请等待完成后再关闭窗口。", false)
				return 0
			}
		}
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	result, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return result
}

func (g *setupGUI) beginInstall() {
	g.mu.Lock()
	if g.busy {
		g.mu.Unlock()
		return
	}
	g.busy = true
	g.installError = nil
	g.mu.Unlock()

	serverURL := getSetupText(g.serverURL)
	token := getSetupText(g.token)
	name := getSetupText(g.name)
	serverCA := getSetupText(g.serverCA)
	if !g.existing {
		var err error
		serverURL, err = normalizeServerURL(serverURL)
		if err != nil {
			g.finishInstall(err)
			return
		}
		if strings.TrimSpace(token) == "" {
			g.finishInstall(errors.New("一次性注册令牌不能为空"))
			return
		}
		if strings.TrimSpace(name) == "" {
			g.finishInstall(errors.New("服务器显示名称不能为空"))
			return
		}
	}
	procEnableWindow.Call(g.install, 0)
	procEnableWindow.Call(g.close, 0)
	setSetupText(g.status, "正在检查中心服务器连接并安装 Agent，请不要关闭窗口……")

	go func() {
		var err error
		if !g.existing {
			err = checkControlCenterConnectivity(serverURL)
		}
		if err == nil {
			err = install(serverURL, token, name, serverCA)
		}
		g.mu.Lock()
		g.installError = err
		g.mu.Unlock()
		procPostMessageW.Call(g.window, wmAppInstallDone, 0, 0)
	}()
}

func (g *setupGUI) finishInstall(err error) {
	g.mu.Lock()
	g.installError = err
	g.busy = false
	g.mu.Unlock()
	procEnableWindow.Call(g.install, 1)
	procEnableWindow.Call(g.close, 1)
	setSetupText(g.status, "输入信息有误：\r\n"+err.Error())
	showSetupMessage(err.Error(), true)
}

func (g *setupGUI) browseServerCA() {
	filter, _ := windows.UTF16PtrFromString("CA certificates (*.crt;*.pem)\x00*.crt;*.pem\x00All files (*.*)\x00*.*\x00\x00")
	title, _ := windows.UTF16PtrFromString("选择 SSLGuard 中心服务器 CA 证书")
	buffer := make([]uint16, 32768)
	fileName, _ := windows.UTF16PtrFromString("")
	copy(buffer, windows.StringToUTF16(fileNameString(fileName)))
	dialog := setupOpenFileName{
		StructSize: uint32(unsafe.Sizeof(setupOpenFileName{})),
		Owner:      g.window,
		Filter:     filter,
		File:       &buffer[0],
		MaxFile:    uint32(len(buffer)),
		Title:      title,
		Flags:      ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir,
	}
	if selected, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&dialog))); selected != 0 {
		setSetupText(g.serverCA, windows.UTF16ToString(buffer))
	}
}

func fileNameString(value *uint16) string {
	if value == nil {
		return ""
	}
	return windows.UTF16ToString(unsafe.Slice(value, 1))
}

func setSetupText(window uintptr, value string) {
	text, err := windows.UTF16PtrFromString(value)
	if err == nil {
		procSetWindowTextW.Call(window, uintptr(unsafe.Pointer(text)))
	}
}

func getSetupText(window uintptr) string {
	length, _, _ := procGetWindowTextLengthW.Call(window)
	if length == 0 {
		return ""
	}
	buffer := make([]uint16, int(length)+1)
	procGetWindowTextW.Call(window, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	return windows.UTF16ToString(buffer)
}

func showSetupMessage(message string, isError bool) {
	text, err := windows.UTF16PtrFromString(message)
	if err != nil {
		return
	}
	title, _ := windows.UTF16PtrFromString("SSLGuard Agent")
	flags := mbOK | mbIconInformation
	if isError {
		flags = mbOK | mbIconError
	}
	owner := uintptr(0)
	if activeSetupGUI != nil {
		owner = activeSetupGUI.window
	}
	procMessageBoxW.Call(owner, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), flags)
}
