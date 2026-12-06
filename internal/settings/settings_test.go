package settings

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMissingGivesDefaults(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := Default()
	if s.RefreshMinutes != d.RefreshMinutes || !s.BypassRU || s.IPv6 != "block" || s.ProbeURL == "" {
		t.Fatalf("умолчания: %+v", s)
	}
}

func TestRoundTripAndBOM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	s := Default()
	s.SubscriptionURL = "https://x.example/sub"
	s.PreferredServer = "NL"
	if err := Save(p, s); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append([]byte("\xEF\xBB\xBF"), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.SubscriptionURL != s.SubscriptionURL || got.PreferredServer != "NL" {
		t.Fatalf("%+v", got)
	}
}

func TestNormalizeFixesBadValues(t *testing.T) {
	s := Settings{RefreshMinutes: -5, IPv6: "weird", LogLevel: "loud"}
	s.Normalize()
	if s.RefreshMinutes <= 0 || (s.IPv6 != "block" && s.IPv6 != "proxy") || s.ProbeURL == "" || len(s.TunDNS) == 0 {
		t.Fatalf("%+v", s)
	}
}

func TestNormalizeSharesRefresh(t *testing.T) {
	s := Settings{RefreshMinutes: 60, RulesRefreshMinutes: 15}
	s.Normalize()
	if s.RefreshMinutes != 60 || s.RulesRefreshMinutes != 60 {
		t.Fatalf("один период: %d %d", s.RefreshMinutes, s.RulesRefreshMinutes)
	}
	s = Settings{RefreshMinutes: 0, RulesRefreshMinutes: 15}
	s.Normalize()
	if s.RefreshMinutes != 360 || s.RulesRefreshMinutes != 360 {
		t.Fatalf("пустое значение: %d %d", s.RefreshMinutes, s.RulesRefreshMinutes)
	}
}

func TestNormalizeLanguage(t *testing.T) {
	s := Settings{Language: " RU "}
	s.Normalize()
	if s.Language != "ru" {
		t.Fatalf("%q", s.Language)
	}
	s.Language = "de"
	s.Normalize()
	if s.Language != "" {
		t.Fatalf("неизвестный язык должен следовать Windows, получено %q", s.Language)
	}
}

func TestBrokenJSONReturnsDefaultsAndError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	_ = os.WriteFile(p, []byte("{not json"), 0o600)
	s, err := Load(p)
	if err == nil {
		t.Fatal("ожидалась ошибка")
	}
	if s.RefreshMinutes == 0 {
		t.Fatal("при ошибке нужны настройки по умолчанию")
	}
}

func TestWriteFileAtomicOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "f.txt")
	for _, c := range []string{"one", "two"} {
		if err := WriteFileAtomic(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	if string(b) != "two" {
		t.Fatalf("%q", b)
	}
}

func TestNormalizeURL(t *testing.T) {
	cases := map[string]string{
		"":                           "",
		"  example.org/sub/abc ":     "https://example.org/sub/abc",
		"https://example.org/x":      "https://example.org/x",
		"http://example.org/x":       "http://example.org/x",
		"//example.org/x":            "https://example.org/x",
		"ftp://example.org/x":        "ftp://example.org/x", // отклонит проверка схемы
		"HTTPS://Example.org/Path":   "HTTPS://Example.org/Path",
		"panel.example.com:2096/sub": "https://panel.example.com:2096/sub",
	}
	for in, want := range cases {
		if got := NormalizeURL(in); got != want {
			t.Errorf("NormalizeURL(%q) = %q, ожидалось %q", in, got, want)
		}
	}
}

func TestNewFeatureDefaultsAndMode(t *testing.T) {
	d := Default()
	if d.Mode != "rules" || !d.Notify || !d.RouteLog || d.KillSwitch {
		t.Fatalf("умолчания: режим %q, уведомления %v, журнал маршрутов %v, kill switch %v", d.Mode, d.Notify, d.RouteLog, d.KillSwitch)
	}
	// старый settings.json без новых полей: действуют умолчания
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"subscription_url":"https://x.example/s","enabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil || s.Mode != "rules" || !s.Notify || !s.RouteLog {
		t.Fatalf("старые настройки: %+v %v", s, err)
	}
	for in, want := range map[string]string{"global": "global", "DIRECT": "direct", " Rules ": "rules", "": "rules", "что-то": "rules"} {
		s := Default()
		s.Mode = in
		s.Normalize()
		if s.Mode != want {
			t.Errorf("режим %q → %q, ожидалось %q", in, s.Mode, want)
		}
	}
}
