//go:build windows

package ui

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	dwmapi  = windows.NewLazySystemDLL("dwmapi.dll")
	shcore  = windows.NewLazySystemDLL("shcore.dll")
	ntdll   = windows.NewLazySystemDLL("ntdll.dll")
	uxtheme = windows.NewLazySystemDLL("uxtheme.dll")

	pGetCursorPos        = user32.NewProc("GetCursorPos")
	pMonitorFromPoint    = user32.NewProc("MonitorFromPoint")
	pGetMonitorInfoW     = user32.NewProc("GetMonitorInfoW")
	pFindWindowW         = user32.NewProc("FindWindowW")
	pShowWindow          = user32.NewProc("ShowWindow")
	pSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	pIsIconic            = user32.NewProc("IsIconic")
	pGetForegroundWindow = user32.NewProc("GetForegroundWindow")
	pSetWindowPos        = user32.NewProc("SetWindowPos")
	pSetWindowLongPtrW   = user32.NewProc("SetWindowLongPtrW")
	pGetWindowLongPtrW   = user32.NewProc("GetWindowLongPtrW")
	pSendMessageW        = user32.NewProc("SendMessageW")
	pLoadImageW          = user32.NewProc("LoadImageW")
	pGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	pGetDpiForMonitor    = shcore.NewProc("GetDpiForMonitor")
	pDwmSetWindowAttr    = dwmapi.NewProc("DwmSetWindowAttribute")
	pDwmExtendFrame      = dwmapi.NewProc("DwmExtendFrameIntoClientArea")
	pRtlGetVersion       = ntdll.NewProc("RtlGetVersion")
)

type point struct{ X, Y int32 }
type rect struct{ Left, Top, Right, Bottom int32 }
type monitorInfo struct {
	Size    uint32
	Monitor rect
	Work    rect
	Flags   uint32
}

// CursorPos возвращает положение курсора в физических пикселях.
func CursorPos() (int, int) {
	var p point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&p)))
	return int(p.X), int(p.Y)
}

// workArea — рабочая область монитора (без панели задач) и его DPI для точки (x, y).
func workArea(x, y int) (rect, int) {
	// MONITOR_DEFAULTTONEAREST = 2; point передаётся по значению как int64
	pt := uintptr(uint32(int32(x))) | uintptr(uint64(uint32(int32(y)))<<32)
	h, _, _ := pMonitorFromPoint.Call(pt, 2)
	mi := monitorInfo{Size: uint32(unsafe.Sizeof(monitorInfo{}))}
	if r, _, _ := pGetMonitorInfoW.Call(h, uintptr(unsafe.Pointer(&mi))); r == 0 {
		return rect{0, 0, 1920, 1040}, 96
	}
	var dx, dy uint32
	dpi := 96
	if r, _, _ := pGetDpiForMonitor.Call(h, 0 /* MDT_EFFECTIVE_DPI */, uintptr(unsafe.Pointer(&dx)), uintptr(unsafe.Pointer(&dy))); r == 0 && dx > 0 {
		dpi = int(dx)
	}
	return mi.Work, dpi
}

// windowsBuild возвращает номер сборки Windows (22621 и выше — Mica через DWMWA_SYSTEMBACKDROP_TYPE).
func windowsBuild() uint32 {
	type osVersionInfo struct {
		Size                          uint32
		Major, Minor, Build, Platform uint32
		CSD                           [128]uint16
	}
	var v osVersionInfo
	v.Size = uint32(unsafe.Sizeof(v))
	pRtlGetVersion.Call(uintptr(unsafe.Pointer(&v)))
	return v.Build
}

func dwmSet(hwnd uintptr, attr uint32, val int32) bool {
	r, _, _ := pDwmSetWindowAttr.Call(hwnd, uintptr(attr), uintptr(unsafe.Pointer(&val)), 4)
	return r == 0
}

// applyBackdrop включает скруглённые углы, тёмную рамку и фон Mica (или Acrylic для всплывающего окна).
// Возвращает true, если материал применён и страница может быть прозрачной.
func applyBackdrop(hwnd uintptr, dark, popup bool) bool {
	dwmSet(hwnd, 20, boolInt(dark)) // DWMWA_USE_IMMERSIVE_DARK_MODE
	dwmSet(hwnd, 33, 2)             // DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND
	if windowsBuild() < 22621 {
		return false // Windows 10 и ранние сборки 11: без Mica
	}
	kind := int32(2) // DWMSBT_MAINWINDOW (Mica)
	if popup {
		kind = 3 // DWMSBT_TRANSIENTWINDOW (Acrylic)
	}
	if !dwmSet(hwnd, 38, kind) { // DWMWA_SYSTEMBACKDROP_TYPE
		return false
	}
	margins := [4]int32{-1, -1, -1, -1}
	r, _, _ := pDwmExtendFrame.Call(hwnd, uintptr(unsafe.Pointer(&margins)))
	return r == 0
}

func boolInt(b bool) int32 {
	if b {
		return 1
	}
	return 0
}

// loadIconFile загружает значок нужного размера из .ico на диске.
func loadIconFile(path string, size int) uintptr {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0
	}
	// IMAGE_ICON = 1, LR_LOADFROMFILE = 0x10
	h, _, _ := pLoadImageW.Call(0, uintptr(unsafe.Pointer(p)), 1, uintptr(size), uintptr(size), 0x10)
	return h
}

// setWindowIcon выставляет большой и малый значки окна (WM_SETICON).
func setWindowIcon(hwnd uintptr, icoPath string) {
	cxBig, _, _ := pGetSystemMetrics.Call(11)   // SM_CXICON
	cxSmall, _, _ := pGetSystemMetrics.Call(49) // SM_CXSMICON
	if h := loadIconFile(icoPath, int(cxBig)); h != 0 {
		pSendMessageW.Call(hwnd, 0x0080, 1, h) // WM_SETICON, ICON_BIG
	}
	if h := loadIconFile(icoPath, int(cxSmall)); h != 0 {
		pSendMessageW.Call(hwnd, 0x0080, 0, h) // ICON_SMALL
	}
}

// findWindow ищет окно по заголовку.
func findWindow(title string) uintptr {
	t, _ := windows.UTF16PtrFromString(title)
	h, _, _ := pFindWindowW.Call(0, uintptr(unsafe.Pointer(t)))
	return h
}

// focusWindow выводит окно на передний план (разворачивает, если свёрнуто).
func focusWindow(h uintptr) {
	if r, _, _ := pIsIconic.Call(h); r != 0 {
		pShowWindow.Call(h, 9) // SW_RESTORE
	}
	pSetForegroundWindow.Call(h)
}

func foregroundWindow() uintptr {
	h, _, _ := pGetForegroundWindow.Call()
	return h
}

// localAppData — %LOCALAPPDATA%\VMVVPN (личная папка пользователя: профиль окна, ui.json).
func localAppData() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base, _ = os.UserCacheDir()
	}
	d := filepath.Join(base, "VMVVPN")
	_ = os.MkdirAll(d, 0o700)
	return d
}

// enableDarkMenus разрешает контекстным меню следовать тёмной теме системы (uxtheme, порядковые номера 135 и 136).
func enableDarkMenus() {
	defer func() { _ = recover() }()
	if err := uxtheme.NewProc("#135").Find(); err != nil {
		return
	}
	uxtheme.NewProc("#135").Call(1) // SetPreferredAppMode(AllowDark)
	if uxtheme.NewProc("#136").Find() == nil {
		uxtheme.NewProc("#136").Call() // FlushMenuThemes
	}
}
