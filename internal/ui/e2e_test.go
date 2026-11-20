package ui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"vmvvpn/internal/api"
	"vmvvpn/internal/guard"
)

// Сохранение настроек через весь путь: окно → сервер интерфейса → API → настоящий надзиратель.
func TestSaveSettingsE2E(t *testing.T) {
	dir := t.TempDir()
	g := guard.New(guard.Options{DataDir: dir, InstallDir: dir, Version: "t"})
	s := NewServer(api.Handler(g, "t"), "t", "test", SystemEnv)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	if resp, err := c.Get(s.URL("/", nil)); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	base := "http://127.0.0.1:" + itoa(s.Port)
	do := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		req.Header.Set("X-VMVPN", "1")
		req.Header.Set("Origin", base)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	body := `{"subscription_url":"https://example.org/sub/abc","rules_url":"https://example.org/proxy.conf","refresh_minutes":360,"rules_refresh_minutes":60,"preferred_server":"","udp_mode":"","block_quic":true,"ipv6":"block"}`
	code, out := do("PUT", "/api/settings", body)
	if code != 200 {
		t.Fatalf("PUT: %d %s", code, out)
	}
	_, st := do("GET", "/api/state", "")
	var m map[string]any
	_ = json.Unmarshal([]byte(st), &m)
	if m["sub_url_set"] != true {
		t.Fatalf("после сохранения sub_url_set=%v: %s", m["sub_url_set"], st)
	}
	_, got := do("GET", "/api/settings", "")
	if !strings.Contains(got, "example.org/sub/abc") {
		t.Fatalf("настройки не сохранились: %s", got)
	}
	// адрес, набранный вручную без схемы, получает https://
	if code, out := do("PUT", "/api/settings", `{"subscription_url":"panel.example.com:2096/sub/xyz","rules_url":""}`); code != 200 {
		t.Fatalf("PUT без схемы: %d %s", code, out)
	}
	_, got = do("GET", "/api/settings", "")
	if !strings.Contains(got, `"https://panel.example.com:2096/sub/xyz"`) {
		t.Fatalf("https:// не подставлен: %s", got)
	}
	_ = url.Values{}
}

// Проверка правил через весь путь «окно → сервер интерфейса → API».
func TestExplainEndpoint(t *testing.T) {
	s, _ := startMock(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	if resp, err := c.Get(s.URL("/", nil)); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	base := "http://127.0.0.1:" + itoa(s.Port)
	post := func(input string) (int, string) {
		req, _ := http.NewRequest("POST", base+"/api/explain", strings.NewReader(`{"input":"`+input+`"}`))
		req.Header.Set("X-VMVPN", "1")
		req.Header.Set("Origin", base)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, out := post("yandex.ru")
	if code != 200 || !strings.Contains(out, `"outcome":"direct"`) || !strings.Contains(out, "DOMAIN-SUFFIX,yandex.ru,DIRECT") {
		t.Fatalf("yandex.ru: %d %s", code, out)
	}
	code, out = post("whoer.net")
	if code != 200 || !strings.Contains(out, `"outcome":"proxy"`) {
		t.Fatalf("whoer.net: %d %s", code, out)
	}
	if code, out = post("не домен"); code != 422 {
		t.Fatalf("ожидалась ошибка 422, получено %d %s", code, out)
	}
}

// Без правил проверка объясняет, что делать, а не падает.
func TestExplainWithoutRules(t *testing.T) {
	dir := t.TempDir()
	g := guard.New(guard.Options{DataDir: dir, InstallDir: dir, Version: "t"})
	if _, err := g.ExplainTarget(t.Context(), "yandex.ru"); err == nil || !strings.Contains(err.Error(), "не указана") {
		t.Fatalf("ожидалось объяснение про отсутствие ссылки на правила, получено %v", err)
	}
}

// Режим, Kill Switch, уведомления и журнал маршрутов сохраняются через весь путь.
func TestModeAndKillSwitchSettings(t *testing.T) {
	dir := t.TempDir()
	g := guard.New(guard.Options{DataDir: dir, InstallDir: dir, Version: "t"})
	s := NewServer(api.Handler(g, "t"), "t", "test", SystemEnv)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	if resp, err := c.Get(s.URL("/", nil)); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	base := "http://127.0.0.1:" + itoa(s.Port)
	do := func(method, path, body string) string {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		req.Header.Set("X-VMVPN", "1")
		req.Header.Set("Origin", base)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	do("PUT", "/api/settings", `{"mode":"global","kill_switch":true,"notify":false,"route_log":false}`)
	got := do("GET", "/api/settings", "")
	for _, want := range []string{`"mode":"global"`, `"kill_switch":true`, `"notify":false`, `"route_log":false`} {
		if !strings.Contains(got, want) {
			t.Errorf("в настройках нет %s: %s", want, got)
		}
	}
	if st := do("GET", "/api/state", ""); !strings.Contains(st, `"mode":"global"`) {
		t.Errorf("режим не попал в состояние: %s", st)
	}
	do("PUT", "/api/settings", `{"mode":"абракадабра"}`)
	if got := do("GET", "/api/settings", ""); !strings.Contains(got, `"mode":"rules"`) {
		t.Errorf("неизвестный режим должен превращаться в rules: %s", got)
	}
	// журнал маршрутов и пинг серверов отвечают (пусто, но без ошибок)
	if r := do("GET", "/api/routes", ""); !strings.Contains(r, `"items"`) {
		t.Errorf("/api/routes: %s", r)
	}
	if r := do("POST", "/api/ping", "{}"); !strings.HasPrefix(strings.TrimSpace(r), "{") {
		t.Errorf("/api/ping: %s", r)
	}
	if r := do("POST", "/api/routes/clear", "{}"); !strings.Contains(r, "ok") {
		t.Errorf("/api/routes/clear: %s", r)
	}
}
