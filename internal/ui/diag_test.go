package ui

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestDiagnosticsReportAndSave(t *testing.T) {
	old := DiagDomains
	DiagDomains = []string{"nonexistent.invalid"} // без реальной сети
	defer func() { DiagDomains = old }()
	t.Setenv("VMVVPN_DESKTOP", t.TempDir())

	call := func(ctx context.Context, method, path string, body []byte) ([]byte, error) {
		switch {
		case path == "/state":
			return []byte(`{"phase":"on","server":"vpn.example.org-ivan@example.com","rules":{"x":1}}`), nil
		case path == "/settings":
			return []byte(`{"subscription_url":"https://panel.example.com:2096/sub/SECRETTOKEN","rules_url":"https://example.org/proxy.conf"}`), nil
		case path == "/explain":
			return []byte(`{"text":"nonexistent.invalid, порт 443\n\nИтог: ЧЕРЕЗ VPN"}`), nil
		case strings.HasPrefix(path, "/log"):
			return []byte("запись журнала https://x.example/secret/path и user@example.com"), nil
		}
		return nil, os.ErrNotExist
	}
	path, err := SaveDiagnostics(context.Background(), "1.0.0.test", call)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, want := range []string{"VMVVPN 1.0.0.test", "Состояние службы", "Куда пойдут сайты по правилам", "ЧЕРЕЗ VPN", "curl IPv4 → nonexistent.invalid", "curl IPv6 →", "Журнал Xray"} {
		if !strings.Contains(text, want) {
			t.Errorf("в отчёте нет %q", want)
		}
	}
	for _, secret := range []string{"SECRETTOKEN", "/secret/path", "ivan", "user@example.com"} {
		if strings.Contains(text, secret) {
			t.Errorf("в отчёт попал секрет %q", secret)
		}
	}
}
