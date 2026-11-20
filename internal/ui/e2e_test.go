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
	_ = url.Values{}
}
