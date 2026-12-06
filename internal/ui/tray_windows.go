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
	"vmvvpn/internal/installer"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/winsvc"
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

	mu                                           sync.Mutex
	state                                        guard.State
	online                                       bool
	icon                                         string
	tooltip                                      string
	toggle                                       *systray.MenuItem
	refreshItem, settingsItem, logItem, quitItem *systray.MenuItem
	mainWin, edgeWin                             *exec.Cmd

	notifier Notifier // уведомления о потере связи, восстановлении и смене сервера
	lang     string
}

func (t *tray) tr(en, ru string) string {
	if t.lang == "ru" {
		return ru
	}
	return en
}

// RunTray запускает значок: один экземпляр на пользователя, значок в трее, окна — дочерними процессами.
func RunTray(o TrayOptions) error {
	uiLog("запуск значка: версия %s, аргументы %v", o.Version, os.Args[1:])
	// «Выйти» останавливает службу. Следующий запуск из меню Пуск должен поднять её до окна,
	// иначе окно остаётся с текстом «нет связи со службой».
	if err := EnsureService(winsvc.Running, winsvc.Start); err != nil {
		uiLog("не удалось запустить службу: %v", err)
	}
	name, _ := windows.UTF16PtrFromString(mutexName)
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		uiLog("значок уже запущен, этот экземпляр завершается")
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
	t := &tray{o: o, self: self, client: api.Client(o.DataDir), lang: "en"}
	if s, err := settings.Load(filepath.Join(o.DataDir, "settings.json")); err == nil {
		t.lang = ResolveLanguage(s.Language, WindowsUILanguage())
	}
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

	// Автозапуск самовосстанавливается: если запись в реестре или ярлык пропали (чистка автозагрузки, обновление),
	// значок при каждом запуске из папки программы пишет их заново.
	if installer.RunningFromInstallDir() {
		if err := installer.RegisterAutostart(self); err != nil {
			uiLog("не удалось обновить автозапуск: %v", err)
		}
	}
	go func() {
		// значок попадает в скрытую область панели задач; закрепляем его на видном месте (после первого показа)
		for i := 0; i < 10; i++ {
			time.Sleep(3 * time.Second)
			if promoteTrayIcon(self) {
				uiLog("значок закреплён на панели задач")
				return
			}
		}
	}()

	registerToastApp()
	enableDarkMenus()
	uiLog("значок запущен, порт интерфейса %d", t.srv.Port)
	systray.Run(t.onReady, func() {})
	uiLog("значок закрыт")
	return nil
}

func (t *tray) onReady() {
	t.setIcon("off")
	systray.SetTitle("VMVVPN")
	systray.SetTooltip("VMVVPN")

	t.toggle = systray.AddMenuItem(t.tr("Turn on", "Включить"), t.tr("Turn protection on or off", "Включить или выключить защиту"))
	t.refreshItem = systray.AddMenuItem(t.tr("Refresh subscription and rules", "Обновить подписку и правила"), t.tr("Download the subscription and rules again", "Скачать подписку и правила заново"))
	t.settingsItem = systray.AddMenuItem(t.tr("Settings", "Настройки"), "")
	t.logItem = systray.AddMenuItem(t.tr("Open log", "Открыть журнал"), "")
	systray.AddSeparator()
	t.quitItem = systray.AddMenuItem(t.tr("Quit", "Выйти"), t.tr("Stop the services and exit", "Остановить службы и выйти"))

	// левый клик — сразу главное окно; правый — меню (по умолчанию)
	systray.SetOnTapped(func() { t.openMain(false) })

	go func() {
		for {
			select {
			case <-t.toggle.ClickedCh:
				t.mu.Lock()
				on := !(t.state.Enabled)
				t.mu.Unlock()
				go t.post("/enable", map[string]bool{"on": on})
			case <-t.refreshItem.ClickedCh:
				go t.post("/refresh", map[string]bool{})
			case <-t.settingsItem.ClickedCh:
				t.openMain(true)
			case <-t.logItem.ClickedCh:
				t.openMainWith(url.Values{"view": {"settings"}, "log": {"1"}})
			case <-t.quitItem.ClickedCh:
				Quit(t.closeWindows, winsvc.Stop, func(code int) {
					systray.Quit()
					os.Exit(code)
				})
				return
			}
		}
	}()
	go t.pollLoop()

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
func TooltipFor(st guard.State, online bool, lang string) string {
	ru := lang == "ru"
	switch {
	case !online:
		if ru {
			return "VMVVPN - служба не отвечает"
		}
		return "VMVVPN - the service is not responding"
	case !st.SubURLSet && !st.Enabled:
		if ru {
			return "VMVVPN - нужна настройка"
		}
		return "VMVVPN - setup required"
	}
	switch st.Phase {
	case guard.PhaseOn:
		if st.Server != "" {
			if ru {
				return "VPN включён - " + st.Server
			}
			return "VPN is on - " + st.Server
		}
		if ru {
			return "VPN включён"
		}
		return "VPN is on"
	case guard.PhaseConnecting:
		if st.Attempts > 0 {
			if ru {
				return "VPN - нет соединения, пробую другой сервер..."
			}
			return "VPN - no connection, trying another server..."
		}
		if ru {
			return "VPN - подключаюсь..."
		}
		return "VPN - connecting..."
	case guard.PhaseError:
		if ru {
			return "VPN - ошибка"
		}
		return "VPN - error"
	}
	if ru {
		return "VPN выключен"
	}
	return "VPN is off"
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
	for _, toast := range t.notifier.Observe(st, online, st.Notify, time.Now()) {
		go showToast(toast.Title, toast.Text)
	}
	icon, tip := IconFor(st, online), TooltipFor(st, online, t.lang)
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
	if s, err := settings.Load(filepath.Join(t.o.DataDir, "settings.json")); err == nil {
		t.lang = ResolveLanguage(s.Language, WindowsUILanguage())
	}
	if st.Enabled {
		t.toggle.SetTitle(t.tr("Turn off", "Выключить"))
	} else {
		t.toggle.SetTitle(t.tr("Turn on", "Включить"))
	}
	t.refreshItem.SetTitle(t.tr("Refresh subscription and rules", "Обновить подписку и правила"))
	t.settingsItem.SetTitle(t.tr("Settings", "Настройки"))
	t.logItem.SetTitle(t.tr("Open log", "Открыть журнал"))
	t.quitItem.SetTitle(t.tr("Quit", "Выйти"))
	t.quitItem.SetTooltip(t.tr("Stop the services and exit", "Остановить службы и выйти"))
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
		edge := t.edgeFallback(kind, urlStr, x, y, w, h)
		t.mu.Lock()
		t.edgeWin = edge
		t.mu.Unlock()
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
	cmd := exec.Command(edgeExe, args...)
	if cmd.Start() != nil {
		return nil
	}
	return cmd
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

// closeWindows закрывает главное окно до остановки службы.
// Процесс окна отдельный: выход значка сам его не завершает, и окно остаётся с текстом «нет связи со службой».
func (t *tray) closeWindows() {
	t.mu.Lock()
	cmds := []*exec.Cmd{t.mainWin, t.edgeWin}
	t.mainWin, t.edgeWin = nil, nil
	t.mu.Unlock()
	for _, cmd := range cmds {
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	if h := findWindow("VMVVPN"); h != 0 {
		closeWindow(h)
	}
}
