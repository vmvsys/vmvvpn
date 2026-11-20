//go:build !windows

package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeXrayWithRoutes = `#!/bin/sh
if [ "$2" = "-test" ]; then echo "Configuration OK"; exit 0; fi
echo "start" >> "$FAKE_XRAY_LOG"
echo "2026/11/20 16:05:58 [Warning] core: Xray started" >&2
for i in 1 2 3; do
  echo "2026/11/20 16:05:58 [Info] [$i] app/dispatcher: taking detour [direct] for [tcp:www.yandex.ru:443]" >&2
  echo "2026/11/20 16:05:58 [Info] [$i] proxy/freedom: connection opened to tcp:77.88.44.55:443" >&2
done
echo "2026/11/20 16:05:58 [Info] [9] app/dispatcher: taking detour [proxy] for [tcp:whoer.net:443]" >&2
echo "2026/11/20 16:05:59 [Info] [9] app/dispatcher: taking detour [dns-out] for [udp:1.1.1.1:53]" >&2
trap 'exit 0' TERM
while true; do sleep 0.2; done
`

// Полный путь: вывод Xray → фильтр → журнал маршрутов; xray.log остаётся маленьким.
func TestRunBuildsRouteJournal(t *testing.T) {
	h := newHarness(t)
	if err := os.WriteFile(filepath.Join(h.g.opt.InstallDir, "xray"), []byte(fakeXrayWithRoutes), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := h.g.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "записи журнала маршрутов", 20*time.Second, func() bool { return len(h.g.RouteJournal(10)) >= 2 })
	got := map[string]RouteEntry{}
	for _, e := range h.g.RouteJournal(10) {
		got[e.Host] = e
	}
	if y := got["www.yandex.ru"]; y.Outbound != "direct" || y.Count != 3 {
		t.Errorf("yandex: %+v", y)
	}
	if w := got["whoer.net"]; w.Outbound != "proxy" || w.Count != 1 {
		t.Errorf("whoer: %+v", w)
	}
	if _, bad := got["1.1.1.1"]; bad {
		t.Error("DNS-запросы в журнал маршрутов не попадают")
	}
	b, _ := os.ReadFile(filepath.Join(h.g.opt.DataDir, "logs", "xray.log"))
	if strings.Contains(string(b), "[Info]") {
		t.Errorf("строки info не должны попадать в xray.log: %s", b)
	}
	if !strings.Contains(string(b), "[Warning]") {
		t.Errorf("предупреждения должны оставаться в xray.log: %s", b)
	}
	// выключили журнал в настройках — записи удалены
	s := h.g.Settings()
	s.RouteLog = false
	if err := h.g.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if n := len(h.g.RouteJournal(10)); n != 0 {
		t.Errorf("после выключения журнал должен очиститься, записей: %d", n)
	}
}
