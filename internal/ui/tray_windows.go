//go:build windows

package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"fyne.io/systray"
	"golang.org/x/sys/windows"

	"vmvvpn/assets"
	"vmvvpn/internal/api"
	"vmvvpn/internal/guard"
)

// TrayOptions — параметры запуска значка.
type TrayOptions struct {
	Version string
	DataDir string
	Show    bool // сразу открыть главное окно
}

const mutexName = `Local\VMVVPN-UI-Tray`

type uiInfo struct {
	Port  int    `json:"port"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

func uiInfoPath() string { return filepath.Join(localAppData(), "ui.json") }

// activateExisting сообщает уже запущенному значку, что нужно показать окно.
func activateExisting(settingsView bool) error {
	b, err := os.ReadFile(uiInfoPath())
	if err != nil {
		return err
	}
	var info uiInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]bool{"settings": settingsView})
	req, _ := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/api/ui/open-main", info.Port), bytes.NewReader(body))
	req.Header.Set("X-VMVPN", "1")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: info.Token})
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

type tray struct {
	o      TrayOptions
	srv    *Server
	client *http.Client
	self   string

	mu        sync.Mutex
	state     guard.State
	online    bool
	icon      string
	tooltip   string
	toggle    *systray.MenuItem
	mainWin   *exec.Cmd
	host      *exec.Cmd // постоянный скрытый процесс быстрого окна
	hostFails []time.Time
	edgePopup *exec.Cmd // запасной вариант: быстрое окно через Edge
	quitting  bool
}

// RunTray запускает значок: один экземпляр на пользователя, значок в трее, окна — дочерними процессами.
func RunTray(o TrayOptions) error {
	name, _ := windows.UTF16PtrFromString(mutexName)
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		// значок уже работает: просто показываем окно
		if o.Show {
			_ = activateExisting(false)
		}
		return nil
	}
	defer windows.CloseHandle(h)

	self, err := os.Executable()
	if err != nil {
		return err
	}
	t := &tray{o: o, self: self, client: api.Client(o.DataDir)}
	t.srv = NewServer(ServiceTransport{RT: api.ServiceRoundTripper(o.DataDir)}, o.Version, "windows", SystemEnv)
	t.srv.Hooks.OpenMain = t.openMain
	t.srv.Hooks.Diagnose = func(ctx context.Context) (string, error) {
		return SaveDiagnostics(ctx, o.Version, t.serviceCall)
	}
	if err := t.srv.Start(); err != nil {
		return err
	}
	defer t.srv.Close()
	info, _ := json.Marshal(uiInfo{Port: t.srv.Port, Token: t.srv.Token, PID: os.Getpid()})
	_ = os.WriteFile(uiInfoPath(), info, 0o600)
	defer os.Remove(uiInfoPath())

	enableDarkMenus()
	systray.Run(t.onReady, func() {})
	return nil
}

func (t *tray) onReady() {
	t.setIcon("off")
	systray.SetTitle("VMVVPN")
	systray.SetTooltip("VMVVPN")

	t.toggle = systray.AddMenuItem("Включить", "Включить или выключить защиту")
	refresh := systray.AddMenuItem("Обновить подписку и правила", "Скачать подписку и правила заново")
	settings := systray.AddMenuItem("Настройки", "")
	logItem := systray.AddMenuItem("Открыть журнал", "")
	systray.AddSeparator()
	quit := systray.AddMenuItem("Выйти из значка", "Значок закроется, а VPN продолжит работать")

	// левый клик — маленькое окно у трея; правый — меню (по умолчанию)
	systray.SetOnTapped(t.togglePopup)

	go func() {
		for {
			select {
			case <-t.toggle.ClickedCh:
				t.mu.Lock()
				on := !(t.state.Enabled)
				t.mu.Unlock()
				go t.post("/enable", map[string]bool{"on": on})
			case <-refresh.ClickedCh:
				go t.post("/refresh", map[string]bool{})
			case <-settings.ClickedCh:
				t.openMain(true)
			case <-logItem.ClickedCh:
				t.openMainWith(url.Values{"view": {"settings"}, "log": {"1"}})
			case <-quit.ClickedCh:
				systray.Quit()
				return
			}
		}
	}()
	go t.pollLoop()
	t.startHost()

	if t.o.Show {
		go func() { time.Sleep(300 * time.Millisecond); t.openMain(false) }()
	}
}

// serviceCall — обращение к службе по каналу (для диагностики).
func (t *tray) serviceCall(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://vmvvpn"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, err = buf.ReadFrom(resp.Body)
	return buf.Bytes(), err
}

func (t *tray) post(path string, body any) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", "http://vmvvpn"+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := t.client.Do(req); err == nil {
		resp.Body.Close()
	}
}

func (t *tray) fetchState() (guard.State, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://vmvvpn/state", nil)
	resp, err := t.client.Do(req)
	if err != nil {
		return guard.State{}, false
	}
	defer resp.Body.Close()
	var st guard.State
	if json.NewDecoder(resp.Body).Decode(&st) != nil {
		return guard.State{}, false
	}
	return st, true
}

func (t *tray) pollLoop() {
	for {
		st, ok := t.fetchState()
		t.mu.Lock()
		t.state, t.online = st, ok
		t.mu.Unlock()
		t.refreshUI(st, ok)
		time.Sleep(1500 * time.Millisecond)
	}
}

// TooltipFor — подсказка у значка: «VPN включён · сервер».
func TooltipFor(st guard.State, online bool) string {
	switch {
	case !online:
		return "VMVVPN · служба не отвечает"
	case !st.SubURLSet && !st.Enabled:
		return "VMVVPN · нужна настройка"
	}
	switch st.Phase {
	case guard.PhaseOn:
		if st.Server != "" {
			return "VPN включён · " + st.Server
		}
		return "VPN включён"
	case guard.PhaseConnecting:
		if st.Attempts > 0 {
			return "VPN · нет соединения, пробую другой сервер…"
		}
		return "VPN · подключаюсь…"
	case guard.PhaseError:
		return "VPN · ошибка"
	}
	return "VPN выключен"
}

// IconFor выбирает значок по состоянию.
func IconFor(st guard.State, online bool) string {
	if !online {
		return "error"
	}
	switch st.Phase {
	case guard.PhaseOn:
		return "on"
	case guard.PhaseConnecting:
		return "connecting"
	case guard.PhaseError:
		return "error"
	}
	return "off"
}

func (t *tray) refreshUI(st guard.State, online bool) {
	icon, tip := IconFor(st, online), TooltipFor(st, online)
	t.mu.Lock()
	changeIcon, changeTip := icon != t.icon, tip != t.tooltip
	t.icon, t.tooltip = icon, tip
	t.mu.Unlock()
	if changeIcon {
		systray.SetIcon(assets.Icon(icon))
	}
	if changeTip {
		systray.SetTooltip(tip)
	}
	if st.Enabled {
		t.toggle.SetTitle("Выключить")
	} else {
		t.toggle.SetTitle("Включить")
	}
}

func (t *tray) setIcon(name string) {
	t.mu.Lock()
	t.icon = name
	t.mu.Unlock()
	systray.SetIcon(assets.Icon(name))
}

// ---------- окна ----------

func (t *tray) spawn(kind, urlStr string, x, y, w, h int) (*exec.Cmd, error) {
	cmd := exec.Command(t.self, "window", "--kind", kind, "--url", urlStr,
		"--x", strconv.Itoa(x), "--y", strconv.Itoa(y), "--w", strconv.Itoa(w), "--h", strconv.Itoa(h),
		"--dark", strconv.FormatBool(SystemDark()))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: false}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// launch запускает окно; если процесс окна упал сразу (нет WebView2), открывает страницу в Edge в режиме приложения.
func (t *tray) launch(kind, urlStr string, x, y, w, h int, done func()) *exec.Cmd {
	cmd, err := t.spawn(kind, urlStr, x, y, w, h)
	if err != nil {
		t.edgeFallback(kind, urlStr, x, y, w, h)
		if done != nil {
			done()
		}
		return nil
	}
	start := time.Now()
	go func() {
		werr := cmd.Wait()
		if werr != nil && time.Since(start) < 6*time.Second {
			t.edgeFallback(kind, urlStr, x, y, w, h)
		}
		if done != nil {
			done()
		}
	}()
	return cmd
}

func findEdge() string {
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		if base := os.Getenv(env); base != "" {
			p := filepath.Join(base, `Microsoft\Edge\Application\msedge.exe`)
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

func (t *tray) edgeFallback(kind, urlStr string, x, y, w, h int) *exec.Cmd {
	edgeExe := findEdge()
	if edgeExe == "" {
		return nil
	}
	args := []string{"--app=" + urlStr, "--user-data-dir=" + filepath.Join(localAppData(), "edge"),
		"--no-first-run", "--no-default-browser-check", fmt.Sprintf("--window-size=%d,%d", w, h)}
	if kind == "popup" {
		args = append(args, fmt.Sprintf("--window-position=%d,%d", x-w/2, y-h-12))
	}
	cmd := exec.Command(edgeExe, args...)
	if cmd.Start() != nil {
		return nil
	}
	return cmd
}

// ---------- быстрое окно у трея ----------

const (
	popupW = 340
	popupH = 380
)

// startHost запускает постоянный скрытый процесс быстрого окна. Он прогревает WebView2 заранее,
// поэтому щелчок по значку показывает окно мгновенно. Если процесс падает, его перезапускают
// (не чаще 3 раз за минуту), а пока его нет, окно открывается через Edge.
func (t *tray) startHost() {
	ClosePopupHost() // хозяин от прежнего значка держит устаревший токен
	for i := 0; i < 20 && PopupHostWindow() != 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	t.mu.Lock()
	if t.quitting {
		t.mu.Unlock()
		return
	}
	now := time.Now()
	recent := t.hostFails[:0]
	for _, f := range t.hostFails {
		if now.Sub(f) < time.Minute {
			recent = append(recent, f)
		}
	}
	t.hostFails = recent
	if len(t.hostFails) >= 3 {
		t.mu.Unlock()
		return // не получается: остаётся запасной путь через Edge
	}
	t.mu.Unlock()

	u := t.srv.URL("/popup.html", nil)
	cmd := exec.Command(t.self, "window", "--kind", "popuphost", "--url", u,
		"--w", strconv.Itoa(popupW), "--h", strconv.Itoa(popupH), "--dark", strconv.FormatBool(SystemDark()))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		t.mu.Lock()
		t.hostFails = append(t.hostFails, time.Now())
		t.mu.Unlock()
		return
	}
	t.mu.Lock()
	t.host = cmd
	t.mu.Unlock()
	go func() {
		err := cmd.Wait()
		t.mu.Lock()
		if t.host == cmd {
			t.host = nil
		}
		quitting := t.quitting
		if err != nil {
			t.hostFails = append(t.hostFails, time.Now())
		}
		t.mu.Unlock()
		if !quitting {
			time.Sleep(2 * time.Second)
			t.startHost()
		}
	}()
}

func (t *tray) stopHost() {
	t.mu.Lock()
	t.quitting = true
	cmd := t.host
	t.mu.Unlock()
	ClosePopupHost()
	if cmd != nil && cmd.Process != nil {
		go func() { time.Sleep(500 * time.Millisecond); _ = cmd.Process.Kill() }()
	}
}

// togglePopup — левый щелчок по значку: показать быстрое окно у значка или спрятать, если оно открыто.
func (t *tray) togglePopup() {
	if TogglePopup() {
		return
	}
	// хозяин не запущен (нет WebView2 или он упал): открываем страницу через Edge
	t.mu.Lock()
	cmd := t.edgePopup
	t.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		t.mu.Lock()
		t.edgePopup = nil
		t.mu.Unlock()
		return
	}
	x, y := CursorPos()
	u := t.srv.URL("/popup.html", nil)
	if c := t.edgeFallback("popup", u, x, y, popupW, popupH); c != nil {
		t.mu.Lock()
		t.edgePopup = c
		t.mu.Unlock()
		go func() {
			_ = c.Wait()
			t.mu.Lock()
			if t.edgePopup == c {
				t.edgePopup = nil
			}
			t.mu.Unlock()
		}()
	}
}

func (t *tray) openMain(settings bool) {
	q := url.Values{}
	if settings {
		q.Set("view", "settings")
	}
	t.openMainWith(q)
}

func (t *tray) openMainWith(q url.Values) {
	t.mu.Lock()
	cmd := t.mainWin
	t.mu.Unlock()
	if cmd != nil {
		if h := findWindow("VMVVPN"); h != 0 {
			focusWindow(h)
			return
		}
	}
	u := t.srv.URL("/", q)
	cmd = t.launch("main", u, 0, 0, 520, 710, func() {
		t.mu.Lock()
		t.mainWin = nil
		t.mu.Unlock()
	})
	t.mu.Lock()
	t.mainWin = cmd
	t.mu.Unlock()
}
