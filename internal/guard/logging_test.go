package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerMasksTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	l := OpenLogger(path, false)
	l.Printf("подписка https://panel.example.com:2096/sub/SECRETTOKEN123?name=x не скачалась")
	l.Printf("правила http://rules.example/proxy.conf?key=ABC ок, а https://host.example без пути")
	b, _ := os.ReadFile(path)
	out := string(b)
	for _, leak := range []string{"SECRETTOKEN123", "name=x", "key=ABC", "proxy.conf"} {
		if strings.Contains(out, leak) {
			t.Errorf("в журнале осталось %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "https://panel.example.com:2096/…") || !strings.Contains(out, "https://host.example без пути") {
		t.Errorf("хост должен остаться:\n%s", out)
	}
}

func TestLoggerRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.log")
	w, err := newRotWriter(path, 1000)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("x", 99) + "\n"
	for i := 0; i < 25; i++ {
		w.Write([]byte(line))
	}
	fi, _ := os.Stat(path)
	if fi.Size() > 1000 {
		t.Errorf("журнал не ротируется: %d байт", fi.Size())
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Error("нет архива .1")
	}
}

func TestLogMasksEmails(t *testing.T) {
	var buf strings.Builder
	w := redactWriter{&buf}
	w.Write([]byte("запущен Xray: vpn.example.org-ivan@example.com — vpn.example.org:443\n"))
	out := buf.String()
	if strings.Contains(out, "ivan") || !strings.Contains(out, "@example.com") {
		t.Fatalf("почта должна маскироваться, остаётся только домен: %q", out)
	}
}
