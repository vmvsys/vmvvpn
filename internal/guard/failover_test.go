//go:build !windows

package guard

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"context"

	"vmvvpn/internal/settings"
)

// Поддельный xray: читает порт сервера из конфига, записывает его в файл «активного» сервера.
// Для порта 1111 в режиме crash сразу завершается (имитация падающего сервера).
const fakeXrayFailover = `#!/bin/sh
if [ "$2" = "-test" ]; then echo "Configuration OK"; exit 0; fi
PORT=$(grep -o '"port": [0-9]*' "$3" | head -1 | grep -o '[0-9]*')
echo "$PORT" > "$FAKE_ACTIVE"
echo "start $PORT" >> "$FAKE_XRAY_LOG"
if [ "$PORT" = "1111" ] && [ "$FAKE_MODE" = "crash" ]; then exit 1; fi
trap 'exit 0' TERM
while true; do sleep 0.1; done
`

func fastTimings(t *testing.T) {
	ob, sg, fp, rp, sp, fb := backoffUnit, startupGrace, fastProbe, retryProbe, slowProbe, fallbackProbeURLs
	backoffUnit, startupGrace = 20*time.Millisecond, 700*time.Millisecond
	fastProbe, retryProbe, slowProbe = 100*time.Millisecond, 100*time.Millisecond, 400*time.Millisecond
	fallbackProbeURLs = nil // без обращения к настоящему интернету
	t.Cleanup(func() {
		backoffUnit, startupGrace, fastProbe, retryProbe, slowProbe, fallbackProbeURLs = ob, sg, fp, rp, sp, fb
	})
}

func failoverGuard(t *testing.T, mode string) (*Guard, string) {
	t.Helper()
	fastTimings(t)
	dir := t.TempDir()
	install, data := filepath.Join(dir, "install"), filepath.Join(dir, "data")
	os.MkdirAll(install, 0o755)
	os.MkdirAll(filepath.Join(data, "logs"), 0o755)
	os.WriteFile(filepath.Join(install, "xray"), []byte(fakeXrayFailover), 0o755)
	active, startLog := filepath.Join(dir, "active.txt"), filepath.Join(dir, "starts.log")
	t.Setenv("FAKE_ACTIVE", active)
	t.Setenv("FAKE_XRAY_LOG", startLog)
	t.Setenv("FAKE_MODE", mode)

	links := "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:1111?type=tcp&security=none#Bad\n" +
		"vless://11111111-2222-3333-4444-555555555555@127.0.0.1:2222?type=tcp&security=none#Good\n"
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, links) }))
	t.Cleanup(subSrv.Close)

	// проба: «туннель» жив, только когда активен сервер 2222; иначе соединение обрывается
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := os.ReadFile(active)
		if strings.TrimSpace(string(b)) == "2222" {
			w.WriteHeader(204)
			return
		}
		if hj, ok := w.(http.Hijacker); ok {
			c, _, _ := hj.Hijack()
			c.Close()
		}
	}))
	t.Cleanup(probeSrv.Close)

	s := settings.Default()
	s.SubscriptionURL = subSrv.URL + "/sub"
	s.ProbeURL = probeSrv.URL
	s.Enabled = true
	if err := settings.Save(filepath.Join(data, "settings.json"), s); err != nil {
		t.Fatal(err)
	}
	StunServers = []string{fakeStun(t)}
	g := New(Options{InstallDir: install, DataDir: data, Version: "test", Log: OpenLogger(filepath.Join(data, "logs", "vmvvpn.log"), false)})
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
	return g, startLog
}

// Первый сервер падает сразу (процесс завершается): после нескольких быстрых сбоев надзиратель переходит на второй.
func TestFailoverWhenServerCrashes(t *testing.T) {
	g, startLog := failoverGuard(t, "crash")
	waitFor(t, "переход на рабочий сервер после сбоев", 30*time.Second, func() bool {
		st := g.Snapshot()
		return st.Phase == PhaseOn && st.Server == "Good"
	})
	b, _ := os.ReadFile(startLog)
	if n := strings.Count(string(b), "start 1111"); n < 3 {
		t.Errorf("до перехода должно быть не меньше 3 попыток на сбойном сервере, было %d", n)
	}
}

// Первый сервер «жив» как процесс, но туннель не пропускает трафик: проверка живости обнаруживает это
// и после повторной неудачи ротация выбирает другой сервер.
func TestFailoverWhenTunnelIsDead(t *testing.T) {
	g, _ := failoverGuard(t, "alive")
	waitFor(t, "переход на сервер с живым туннелем", 60*time.Second, func() bool {
		st := g.Snapshot()
		return st.Phase == PhaseOn && st.Server == "Good"
	})
	st := g.Snapshot()
	if st.Attempts != 0 {
		t.Errorf("после успеха счётчик попыток должен быть 0, а он %d", st.Attempts)
	}
}

// В пути к серверам статус «Нет соединения, пробую другой сервер…» виден как connecting + attempts > 0.
func TestStatusShowsRetryWhileFailing(t *testing.T) {
	g, _ := failoverGuard(t, "crash")
	seen := false
	waitFor(t, "статус повторных попыток", 20*time.Second, func() bool {
		st := g.Snapshot()
		if st.Phase == PhaseConnecting && st.Attempts > 0 {
			seen = true
		}
		return seen
	})
	_ = net.IPv4len
}
