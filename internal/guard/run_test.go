//go:build !windows

package guard

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vmvvpn/internal/settings"
)

const fakeXray = `#!/bin/sh
if [ "$2" = "-test" ]; then echo "Configuration OK"; exit 0; fi
echo "start" >> "$FAKE_XRAY_LOG"
trap 'exit 0' TERM
while true; do sleep 0.2; done
`

type harness struct {
	g        *Guard
	cancel   context.CancelFunc
	startLog string
	subSrv   *httptest.Server
	rulesSrv *httptest.Server
	rulesTxt *string
	resume   chan struct{}
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	install := filepath.Join(dir, "install")
	data := filepath.Join(dir, "data")
	os.MkdirAll(install, 0o755)
	os.MkdirAll(filepath.Join(data, "logs"), 0o755)
	os.WriteFile(filepath.Join(install, "xray"), []byte(fakeXray), 0o755)
	startLog := filepath.Join(dir, "starts.log")
	t.Setenv("FAKE_XRAY_LOG", startLog)

	link := "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=tcp&security=none#Test-1"
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, link) }))
	t.Cleanup(subSrv.Close)
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	t.Cleanup(probeSrv.Close)

	rulesTxt := "[Rule]\nDOMAIN-SUFFIX,a.example,DIRECT\nFINAL,PROXY\n"
	rulesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, rulesTxt) }))
	t.Cleanup(rulesSrv.Close)

	s := settings.Default()
	s.SubscriptionURL = subSrv.URL + "/sub"
	s.ProbeURL = probeSrv.URL
	if err := settings.Save(filepath.Join(data, "settings.json"), s); err != nil {
		t.Fatal(err)
	}
	StunServers = []string{fakeStun(t)}

	g := New(Options{InstallDir: install, DataDir: data, Version: "test", Log: OpenLogger(filepath.Join(data, "logs", "vmvvpn.log"), false)})
	resume := make(chan struct{}, 1)
	g.SetResume(resume)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("надзиратель не остановился за 15 с")
		}
	})
	return &harness{g: g, cancel: cancel, startLog: startLog, subSrv: subSrv, rulesSrv: rulesSrv, rulesTxt: &rulesTxt, resume: resume}
}

func (h *harness) starts() int {
	b, _ := os.ReadFile(h.startLog)
	return strings.Count(string(b), "start")
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("не дождались: %s", what)
}

func TestEnableDisableAndRulesRestart(t *testing.T) {
	h := newHarness(t)
	g := h.g

	waitFor(t, "фаза off при запуске", 5*time.Second, func() bool { return g.Snapshot().Phase == PhaseOff })
	if h.starts() != 0 {
		t.Fatal("Xray не должен запускаться, пока VPN выключен")
	}

	if err := g.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "фаза on", 20*time.Second, func() bool { return g.Snapshot().Phase == PhaseOn })
	st := g.Snapshot()
	if !st.Healthy || st.Server != "Test-1" || st.Servers != 1 {
		t.Fatalf("состояние: %+v", st)
	}
	waitFor(t, "UDP ok (STUN)", 10*time.Second, func() bool { return g.Snapshot().UDP == "ok" })
	if h.starts() != 1 {
		t.Fatalf("запусков %d, ожидался 1", h.starts())
	}

	// задаём правила: Xray должен перезапуститься ровно один раз
	s := g.Settings()
	s.RulesURL = h.rulesSrv.URL + "/proxy.conf"
	if err := g.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "перезапуск после применения правил", 30*time.Second, func() bool { return h.starts() == 2 && g.Snapshot().Phase == PhaseOn })
	if rs := g.Snapshot().Rules; !rs.Active || rs.Applied == 0 {
		t.Fatalf("правила: %+v", rs)
	}

	// обновление без изменений перезапуска не вызывает
	res := g.RefreshNow(context.Background())
	if !res.RulesOK || res.RulesChanged {
		t.Fatalf("повторное обновление: %+v", res)
	}
	time.Sleep(1500 * time.Millisecond)
	if h.starts() != 2 {
		t.Fatalf("Xray перезапущен без изменений правил (запусков %d)", h.starts())
	}

	// правила изменились на сайте — кнопка «Обновить» перезапускает туннель
	*h.rulesTxt = "[Rule]\nDOMAIN-SUFFIX,a.example,DIRECT\nDOMAIN-SUFFIX,b.example,PROXY\nFINAL,PROXY\n"
	res = g.RefreshNow(context.Background())
	if !res.RulesChanged {
		t.Fatalf("изменение правил не замечено: %+v", res)
	}
	waitFor(t, "перезапуск после изменения правил", 30*time.Second, func() bool { return h.starts() == 3 && g.Snapshot().Phase == PhaseOn })

	// битые правила не ломают рабочие и не перезапускают
	*h.rulesTxt = "<html>oops</html>"
	res = g.RefreshNow(context.Background())
	if res.RulesOK || res.RulesChanged {
		t.Fatalf("битые правила: %+v", res)
	}
	time.Sleep(1500 * time.Millisecond)
	if h.starts() != 3 || g.Snapshot().Phase != PhaseOn || !g.Snapshot().Rules.Active {
		t.Fatalf("битые правила повлияли на работу: starts=%d %+v", h.starts(), g.Snapshot().Rules)
	}

	// пауза
	if err := g.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "фаза off после паузы", 10*time.Second, func() bool { return g.Snapshot().Phase == PhaseOff && !g.Snapshot().Running })
}

func TestEnableWithoutSubscriptionIsRefused(t *testing.T) {
	dir := t.TempDir()
	g := New(Options{InstallDir: dir, DataDir: dir, Version: "test"})
	if err := g.SetEnabled(true); err == nil {
		t.Fatal("включение без ссылки на подписку должно быть отклонено понятной ошибкой")
	}
}

func TestSaveSettingsRejectsBadURLs(t *testing.T) {
	dir := t.TempDir()
	g := New(Options{InstallDir: dir, DataDir: dir, Version: "test"})
	for _, u := range []string{"ftp://x/y", "javascript:alert(1)", "просто текст"} {
		s := settings.Default()
		s.SubscriptionURL = u
		if err := g.SaveSettings(s); err == nil {
			t.Errorf("ссылка %q должна быть отклонена", u)
		}
	}
}

// Выход из сна: служба получает событие питания и перезапускает туннель (Wintun и сокеты после сна «протухают»).
func TestResumeRestartsTunnel(t *testing.T) {
	h := newHarness(t)
	if err := h.g.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "фаза on", 20*time.Second, func() bool { return h.g.Snapshot().Phase == PhaseOn })
	before := h.starts()
	h.resume <- struct{}{}
	waitFor(t, "перезапуск после выхода из сна", 30*time.Second, func() bool { return h.starts() == before+1 && h.g.Snapshot().Phase == PhaseOn })
}
