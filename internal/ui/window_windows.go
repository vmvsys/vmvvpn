//go:build windows

package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/pkg/edge"

	"vmvvpn/assets"
)

// WindowOptions — параметры окна. Размеры W и H заданы в независимых от DPI пикселях (DIP).
type WindowOptions struct {
	URL  string
	Kind string // main
	X, Y int
	W, H int
	Dark bool
}

// setBackground задаёт непрозрачный цвет фона WebView2 (под страницей): без белой вспышки при загрузке
// и без «просвечивания» рабочего стола. Доступ к *edge.Chromium идёт через рефлексию: библиотека не выставляет его наружу.
func setBackground(w webview2.WebView, dark bool) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	f := reflect.ValueOf(w).Elem().FieldByName("browser")
	if !f.IsValid() {
		return false
	}
	iface := reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface()
	ch, isChromium := iface.(*edge.Chromium)
	if !isChromium || ch == nil {
		return false
	}
	return setBackgroundChromium(ch, dark)
}

// setBackgroundChromium — то же для готового *edge.Chromium. Цвета совпадают с --bg в app.css.
func setBackgroundChromium(ch *edge.Chromium, dark bool) bool {
	ctl := ch.GetController()
	if ctl == nil {
		return false
	}
	c2 := ctl.GetICoreWebView2Controller2()
	if c2 == nil {
		return false
	}
	col := edge.COREWEBVIEW2_COLOR{A: 255, R: 0xf3, G: 0xf3, B: 0xf3}
	if dark {
		col = edge.COREWEBVIEW2_COLOR{A: 255, R: 0x20, G: 0x20, B: 0x20}
	}
	return c2.PutDefaultBackgroundColor(col) == nil
}

// RunWindow открывает главное окно с веб-интерфейсом и работает, пока оно не закроется.
// Окно живёт в отдельном процессе: сбой WebView2 не должен убивать значок в трее.
func RunWindow(o WindowOptions) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	px, py := CursorPos() // окно открывается на том мониторе, где пользователь
	area, dpi := workArea(px, py)
	scale := float64(dpi) / 96
	w, h := int(float64(o.W)*scale), int(float64(o.H)*scale)
	maxW, maxH := int(area.Right-area.Left)-20, int(area.Bottom-area.Top)-20
	if w > maxW {
		w = maxW
	}
	if h > maxH {
		h = maxH
	}

	dataPath := filepath.Join(localAppData(), "webview")
	wv := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug: false, DataPath: dataPath, AutoFocus: true,
		WindowOptions: webview2.WindowOptions{Title: "VMVVPN", Width: uint(w), Height: uint(h), Center: true},
	})
	if wv == nil {
		return errors.New("не удалось создать окно WebView2 (возможно, не установлен WebView2 Runtime)")
	}
	defer wv.Destroy()
	hwnd := uintptr(wv.Window())

	// значок окна из встроенного ICO
	if icoPath, err := writeTempIcon("app"); err == nil {
		setWindowIcon(hwnd, icoPath)
		defer os.Remove(icoPath)
	}
	wv.SetSize(int(float64(420)*scale), int(float64(520)*scale), webview2.HintMin)

	// Mica и прозрачные страницы убраны: на части систем материал рисовался светлым при тёмной теме,
	// и текст сливался с фоном. Теперь фон страницы всегда непрозрачный и совпадает с темой.
	applyFrame(hwnd, o.Dark)
	setBackground(wv, o.Dark)

	_ = wv.Bind("vmvvpnClose", func() { wv.Dispatch(func() { wv.Terminate() }) })
	wv.Init(`window.vmvvpnClose = window.vmvvpnClose || function(){};`)

	// смена темы Windows «на лету»: обновляем рамку окна и фон под страницей
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		dark := o.Dark
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if d := SystemDark(); d != dark {
					dark = d
					dwmSet(hwnd, 20, boolInt(d))
					wv.Dispatch(func() { setBackground(wv, d) })
				}
			}
		}
	}()

	wv.Navigate(o.URL)
	wv.Run()
	return nil
}

func clamp(v, lo, hi int) int {
	if hi < lo {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// writeTempIcon записывает встроенный ICO во временный файл (LoadImage читает только с диска).
func writeTempIcon(state string) (string, error) {
	data := assets.Icon(state)
	if len(data) == 0 {
		return "", fmt.Errorf("нет значка %s", state)
	}
	f, err := os.CreateTemp("", "vmvvpn-*.ico")
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return "", err
	}
	return f.Name(), nil
}
