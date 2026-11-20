//go:build windows

package ui

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

// Быстрое окно у трея — отдельный постоянный процесс («хозяин»). Он создаётся при запуске значка:
// окно скрыто, WebView2 прогревается и страница загружается заранее. Щелчок по значку лишь посылает
// окну сообщение «показать», поэтому оно появляется мгновенно и сразу у значка, без пустого окна
// и без запуска процесса на каждый щелчок. Пока WebView2 не готов, окно не показывается.

// PopupHostClass — имя класса окна «хозяина» (по нему значок находит окно).
const PopupHostClass = "VMVVPN_PopupHost"

const (
	// WMTogglePopup — сообщение значка: показать окно у курсора или спрятать, если оно открыто.
	WMTogglePopup = 0x8000 + 1 // WM_APP + 1

	wmTimer          = 0x0113
	wmActivate       = 0x0006
	wmSize           = 0x0005
	wmMove           = 0x0003
	wmClose          = 0x0010
	wmDestroy        = 0x0002
	wmEraseBkgnd     = 0x0014
	wsClipChildren   = 0x02000000
	csDropShadow     = 0x00020000
	waInactive       = 0
	hostReadyTimeout = 40 * time.Second
)

var (
	pRegisterClassExW        = user32.NewProc("RegisterClassExW")
	pCreateWindowExW         = user32.NewProc("CreateWindowExW")
	pDefWindowProcW          = user32.NewProc("DefWindowProcW")
	pGetMessageW             = user32.NewProc("GetMessageW")
	pTranslateMessage        = user32.NewProc("TranslateMessage")
	pDispatchMessageW        = user32.NewProc("DispatchMessageW")
	pPostQuitMessage         = user32.NewProc("PostQuitMessage")
	pDestroyWindow           = user32.NewProc("DestroyWindow")
	pPostMessageW            = user32.NewProc("PostMessageW")
	pIsWindowVisible         = user32.NewProc("IsWindowVisible")
	pLoadCursorW             = user32.NewProc("LoadCursorW")
	pSetTimer                = user32.NewProc("SetTimer")
	pAllowSetForeground      = user32.NewProc("AllowSetForegroundWindow")
	pGetWindowThreadProcess  = user32.NewProc("GetWindowThreadProcessId")
	pAttachThreadInput       = user32.NewProc("AttachThreadInput")
	pGetCurrentThreadIDProc  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetCurrentThreadId")
	pSetWindowPosHost        = pSetWindowPos
	pShowWindowHost          = pShowWindow
	pSetForegroundWindowHost = pSetForegroundWindow
)

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

// PopupHostOptions — параметры «хозяина» быстрого окна.
type PopupHostOptions struct {
	URL  string // адрес popup.html с токеном входа
	W, H int    // размер в DIP
	Dark bool
}

type popupHost struct {
	o          PopupHostOptions
	hwnd       uintptr
	ch         *edge.Chromium
	ready      atomic.Bool // страница загружена
	pending    bool        // щелчок пришёл до готовности: покажем, как только загрузится
	dark       bool
	hiddenAt   time.Time
	shownAt    time.Time
	timerTicks int
}

var theHost *popupHost

// PopupHostWindow возвращает окно «хозяина» (0, если ещё не создано или не запущено).
func PopupHostWindow() uintptr {
	c, _ := windows.UTF16PtrFromString(PopupHostClass)
	h, _, _ := pFindWindowW.Call(uintptr(unsafe.Pointer(c)), 0)
	return h
}

// ClosePopupHost просит «хозяина» закрыться (например, при выходе из значка).
func ClosePopupHost() {
	if h := PopupHostWindow(); h != 0 {
		pPostMessageW.Call(h, wmClose, 0, 0)
	}
}

// TogglePopup показывает или прячет быстрое окно. Возвращает false, если «хозяин» не запущен.
func TogglePopup() bool {
	h := PopupHostWindow()
	if h == 0 {
		return false
	}
	// значок получил щелчок и вправе передать окну право выйти на передний план
	var pid uint32
	pGetWindowThreadProcess.Call(h, uintptr(unsafe.Pointer(&pid)))
	if pid != 0 {
		pAllowSetForeground.Call(uintptr(pid))
	}
	pPostMessageW.Call(h, WMTogglePopup, 0, 0)
	return true
}

// RunPopupHost создаёт скрытое окно, прогревает WebView2 и обслуживает сообщения, пока окно не закроют.
func RunPopupHost(o PopupHostOptions) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	h := &popupHost{o: o, dark: o.Dark}
	theHost = h

	var inst windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &inst)
	className, _ := windows.UTF16PtrFromString(PopupHostClass)
	cursor, _, _ := pLoadCursorW.Call(0, 32512) // IDC_ARROW
	wc := wndClassEx{
		Size: uint32(unsafe.Sizeof(wndClassEx{})), Style: csDropShadow,
		WndProc: windows.NewCallback(hostWndProc), Instance: inst,
		Cursor: windows.Handle(cursor), ClassName: className,
	}
	if r, _, err := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return errors.New("не удалось зарегистрировать окно: " + err.Error())
	}
	_, dpi := workArea(0, 0)
	scale := float64(dpi) / 96
	w, ht := int(float64(o.W)*scale), int(float64(o.H)*scale)
	title, _ := windows.UTF16PtrFromString("VMVVPN-popup")
	// скрытое окно без рамки, не в панели задач, поверх остальных; за пределами экрана до первого показа
	hwnd, _, err := pCreateWindowExW.Call(
		wsExToolWindow|wsExTopmost, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)),
		wsPopup|wsClipChildren, uintptr(0xFFFF8300), uintptr(0xFFFF8300) /* -32000 */, uintptr(w), uintptr(ht),
		0, 0, uintptr(inst), 0)
	if hwnd == 0 {
		return errors.New("не удалось создать окно: " + err.Error())
	}
	h.hwnd = hwnd
	applyFrame(hwnd, o.Dark)

	// Если WebView2 не поднялся за разумное время — выходим с ошибкой: значок откроет окно через Edge.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-time.After(hostReadyTimeout):
			if !h.ready.Load() {
				os.Exit(3)
			}
		}
	}()

	ch := edge.NewChromium()
	ch.DataPath = filepath.Join(localAppData(), "webview-popup") // свой профиль: не делится с главным окном
	ch.MessageCallback = func(msg string) {
		if msg == "close" {
			h.hide()
		}
	}
	ch.NavigationCompletedCallback = func(_ *edge.ICoreWebView2, _ *edge.ICoreWebView2NavigationCompletedEventArgs) {
		if h.ready.CompareAndSwap(false, true) && h.pending {
			h.pending = false
			h.show()
		}
	}
	h.ch = ch
	if !ch.Embed(hwnd) {
		return errors.New("не удалось запустить WebView2 (возможно, не установлен WebView2 Runtime)")
	}
	ch.Resize()
	if st, err := ch.GetSettings(); err == nil && st != nil {
		_ = st.PutAreDefaultContextMenusEnabled(false)
		_ = st.PutAreDevToolsEnabled(false)
	}
	setBackgroundChromium(ch, o.Dark)
	ch.Init(`window.vmvvpnClose = function(){ window.chrome.webview.postMessage('close'); };`)
	_ = ch.Hide() // страница не считается видимой, пока окно скрыто: опрос состояния ставится на паузу
	ch.Navigate(o.URL)
	pSetTimer.Call(hwnd, 1, 500, 0)

	var m winMsg
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func hostWndProc(hwnd, msg, wp, lp uintptr) uintptr {
	h := theHost
	if h == nil || h.hwnd == 0 {
		r, _, _ := pDefWindowProcW.Call(hwnd, msg, wp, lp)
		return r
	}
	switch msg {
	case WMTogglePopup:
		h.toggle()
		return 0
	case wmActivate:
		if wp&0xFFFF == waInactive {
			if visible(hwnd) {
				h.hide() // щелчок мимо окна закрывает его, как у обычных всплывающих панелей
			}
		} else if h.ch != nil {
			h.ch.Focus()
		}
		return 0
	case wmSize:
		if h.ch != nil {
			h.ch.Resize()
		}
		return 0
	case wmMove:
		if h.ch != nil {
			_ = h.ch.NotifyParentWindowPositionChanged()
		}
		return 0
	case wmTimer:
		// каждые 0,5 с: если система не отдала окну фокус (и событие деактивации не придёт),
		// окно всё равно закрывается при щелчке в другом месте
		if visible(hwnd) && time.Since(h.shownAt) > 1500*time.Millisecond {
			if fg := foregroundWindow(); fg != 0 && fg != hwnd {
				h.hide()
			}
		}
		// каждые 3 с: смена темы Windows «на лету»
		if h.timerTicks++; h.timerTicks%6 == 0 {
			if d := SystemDark(); d != h.dark {
				h.dark = d
				dwmSet(hwnd, 20, boolInt(d))
				if h.ch != nil {
					setBackgroundChromium(h.ch, d)
				}
			}
		}
		return 0
	case wmEraseBkgnd:
		return 1
	case wmClose:
		pDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, msg, wp, lp)
	return r
}

func visible(hwnd uintptr) bool {
	r, _, _ := pIsWindowVisible.Call(hwnd)
	return r != 0
}

func (h *popupHost) toggle() {
	if visible(h.hwnd) {
		h.hide()
		return
	}
	// щелчок по значку при открытом окне сначала убирает фокус у окна (оно прячется само),
	// а затем приходит сам щелчок: это и есть «закрыть», заново открывать не нужно
	if time.Since(h.hiddenAt) < 400*time.Millisecond {
		return
	}
	if !h.ready.Load() {
		h.pending = true
		return
	}
	h.show()
}

// show ставит окно у курсора (то есть у значка в трее) на нужном мониторе и выводит на передний план.
func (h *popupHost) show() {
	cx, cy := CursorPos()
	area, dpi := workArea(cx, cy)
	scale := float64(dpi) / 96
	w, ht := int(float64(h.o.W)*scale), int(float64(h.o.H)*scale)
	gap := int(8 * scale)
	left, top, right, bottom := int(area.Left), int(area.Top), int(area.Right), int(area.Bottom)
	// по умолчанию окно над курсором и по центру значка
	x, y := cx-w/2, cy-ht-gap
	switch {
	case cy >= bottom: // панель задач снизу
		y = bottom - ht - gap
	case cy < top: // сверху
		y = top + gap
	case cx >= right: // справа
		x, y = right-w-gap, cy-ht/2
	case cx < left: // слева
		x, y = left+gap, cy-ht/2
	}
	x = clamp(x, left+gap, right-w-gap)
	y = clamp(y, top+gap, bottom-ht-gap)

	pSetWindowPosHost.Call(h.hwnd, ^uintptr(0) /* HWND_TOPMOST */, uintptr(x), uintptr(y), uintptr(w), uintptr(ht), 0x0040 /* SWP_SHOWWINDOW */)
	if h.ch != nil {
		h.ch.Resize()
		_ = h.ch.Show()
		h.ch.Eval(`window.vmvvpnRefresh && window.vmvvpnRefresh();`)
	}
	forceForeground(h.hwnd)
	h.shownAt = time.Now()
}

func (h *popupHost) hide() {
	if !visible(h.hwnd) {
		return
	}
	pShowWindowHost.Call(h.hwnd, 0) // SW_HIDE
	if h.ch != nil {
		_ = h.ch.Hide()
	}
	h.hiddenAt = time.Now()
}

// forceForeground выводит окно на передний план, даже если система сначала отказывает:
// временно присоединяет поток к потоку текущего активного окна.
func forceForeground(hwnd uintptr) {
	if r, _, _ := pSetForegroundWindowHost.Call(hwnd); r != 0 {
		return
	}
	fg := foregroundWindow()
	if fg == 0 {
		return
	}
	fgThread, _, _ := pGetWindowThreadProcess.Call(fg, 0)
	me, _, _ := pGetCurrentThreadIDProc.Call()
	if fgThread != 0 && fgThread != me {
		pAttachThreadInput.Call(me, fgThread, 1)
		pSetForegroundWindowHost.Call(hwnd)
		pAttachThreadInput.Call(me, fgThread, 0)
	}
}
