package guard

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseDetour(t *testing.T) {
	good := map[string][4]any{
		"2026/11/20 16:05:58.740105 [Info] [3767850398] app/dispatcher: taking detour [direct] for [tcp:www.yandex.ru:443]": {"www.yandex.ru", "direct", "tcp", 443},
		"2026/11/20 16:05:58 [Info] [1] app/dispatcher: taking detour [proxy] for [udp:77.88.44.55:3478]":                   {"77.88.44.55", "proxy", "udp", 3478},
		"2026/11/20 16:05:58 [Info] [1] app/dispatcher: taking detour [block] for [tcp:[2a02:6b8:a::a]:443]":                {"2a02:6b8:a::a", "block", "tcp", 443},
		"2026/11/20 16:05:58 [Info] [1] app/dispatcher: taking detour [proxy] for [tcp:2a02:6b8:a::a:443]":                  {"2a02:6b8:a::a", "proxy", "tcp", 443},
	}
	for line, w := range good {
		h, out, n, p, ok := parseDetour(line)
		if !ok || h != w[0] || out != w[1] || n != w[2] || p != w[3] {
			t.Errorf("%q → %v %v %v %v %v", line, h, out, n, p, ok)
		}
	}
	for _, line := range []string{
		"2026/11/20 [Info] [1] app/dispatcher: taking detour [dns-out] for [udp:1.1.1.1:53]",
		"2026/11/20 [Info] [1] app/dispatcher: sniffed domain: example.org",
		"2026/11/20 [Warning] core: Xray started",
	} {
		if _, _, _, _, ok := parseDetour(line); ok {
			t.Errorf("не должно разбираться: %q", line)
		}
	}
}

// Info-строки Xray не попадают в xray.log, но учитываются в журнале маршрутов; предупреждения остаются.
func TestXrayLogFilterKeepsFileSmall(t *testing.T) {
	var file bytes.Buffer
	j := NewRouteJournal(filepath.Join(t.TempDir(), "routes.json"))
	f := newXrayLogFilter(&file, "warning", j)
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(f, "2026/11/20 16:05:58 [Info] [%d] app/dispatcher: taking detour [direct] for [tcp:yandex.ru:443]\n", i)
		fmt.Fprintf(f, "2026/11/20 16:05:58 [Info] [%d] proxy/freedom: connection opened to tcp:77.88.44.55:443\n", i)
	}
	f.Write([]byte("2026/11/20 16:06:00 [Warning] proxy/freedom: failed to open connection to tcp:1.2.3.4:443 user@example.com\n"))
	f.Write([]byte("panic: что-то без уровня\n"))
	if got := file.String(); strings.Contains(got, "[Info]") || !strings.Contains(got, "[Warning]") || !strings.Contains(got, "panic") {
		t.Fatalf("xray.log: %q", got)
	}
	if strings.Contains(file.String(), "user@example.com") {
		t.Fatal("почта должна маскироваться")
	}
	if file.Len() > 300 {
		t.Fatalf("файл разросся: %d байт", file.Len())
	}
	snap := j.Snapshot(10)
	if len(snap) != 1 || snap[0].Host != "yandex.ru" || snap[0].Count != 1000 || snap[0].Outbound != "direct" {
		t.Fatalf("журнал маршрутов: %+v", snap)
	}
}

// Журнал не растёт бесконечно: лимит записей, срок хранения, очистка.
func TestRouteJournalBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.json")
	j := NewRouteJournal(path)
	now := time.Now()
	for i := 0; i < routeLogMax*3; i++ {
		j.Add(fmt.Sprintf("host%d.example", i), "proxy", "tcp", 443, now.Add(time.Duration(i)*time.Millisecond))
	}
	j.Add("old.example", "direct", "tcp", 443, now.Add(-8*24*time.Hour))
	j.Flush(true)
	b, _ := os.ReadFile(path)
	var count int
	count = strings.Count(string(b), `"host"`)
	if count > routeLogMax {
		t.Fatalf("в файле %d записей, лимит %d", count, routeLogMax)
	}
	if strings.Contains(string(b), "old.example") {
		t.Fatal("записи старше недели должны удаляться")
	}
	if len(b) > 400<<10 {
		t.Fatalf("файл журнала слишком большой: %d байт", len(b))
	}
	// после перезапуска служба поднимает сохранённое, самые свежие — первыми
	j2 := NewRouteJournal(path)
	if s := j2.Snapshot(1); len(s) != 1 || s[0].Host != fmt.Sprintf("host%d.example", routeLogMax*3-1) {
		t.Fatalf("после загрузки: %+v", s)
	}
	j2.Clear()
	if len(j2.Snapshot(0)) != 0 {
		t.Fatal("журнал не очистился")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("файл журнала должен быть удалён")
	}
}
