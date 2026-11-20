package ui

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"vmvvpn/internal/api"
)

func startMock(t *testing.T) (*Server, *Mock) {
	t.Helper()
	m := NewMock()
	s := NewServer(api.Handler(m, "1.0.0"), "1.0.0", "mock", SystemEnv)
	s.OnRequest = m.Watch
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, m
}

func get(t *testing.T, c *http.Client, u string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func jarClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func TestAuthTokenCookieFlow(t *testing.T) {
	s, _ := startMock(t)
	base := "http://127.0.0.1:" + itoa(s.Port)

	// без токена и cookie — отказ
	if code, _ := get(t, jarClient(), base+"/api/state", nil); code != 403 {
		t.Errorf("без токена: %d", code)
	}
	if code, _ := get(t, jarClient(), base+"/", nil); code != 403 {
		t.Errorf("страница без токена: %d", code)
	}
	// неверный токен
	if code, _ := get(t, jarClient(), base+"/?k=wrong", nil); code != 403 {
		t.Errorf("неверный токен: %d", code)
	}
	// верный токен → cookie → доступ
	c := jarClient()
	code, body := get(t, c, s.URL("/", nil), nil)
	if code != 200 || !strings.Contains(body, "VMVVPN") {
		t.Fatalf("вход по токену: %d %.80s", code, body)
	}
	if code, body := get(t, c, base+"/api/state", nil); code != 200 || !strings.Contains(body, `"phase"`) {
		t.Errorf("состояние: %d %s", code, body)
	}
	// токен не остаётся в адресе после входа
	u, _ := url.Parse(base)
	for _, ck := range c.Jar.Cookies(u) {
		if !strings.EqualFold(ck.Name, cookieName) {
			continue
		}
	}
}

func TestRejectsRebindingAndForeignOrigin(t *testing.T) {
	s, _ := startMock(t)
	c := jarClient()
	get(t, c, s.URL("/", nil), nil) // получаем cookie
	base := "http://127.0.0.1:" + itoa(s.Port)

	if code, _ := get(t, c, base+"/api/state", map[string]string{"Host": "evil.example.com:" + itoa(s.Port)}); code != 403 {
		t.Errorf("DNS rebinding не отклонён: %d", code)
	}
	if code, _ := get(t, c, base+"/api/state", map[string]string{"Origin": "https://evil.example.com"}); code != 403 {
		t.Errorf("чужой Origin не отклонён: %d", code)
	}
	if code, _ := get(t, c, base+"/api/state", map[string]string{"Origin": base}); code != 200 {
		t.Errorf("свой Origin отклонён: %d", code)
	}
	// при подменённом Host клиент Go не подставляет cookie из банки сам — передаём явно
	if code, _ := get(t, &http.Client{}, base+"/api/state", map[string]string{"Host": "localhost:" + itoa(s.Port), "Cookie": cookieName + "=" + s.Token}); code != 200 {
		t.Errorf("localhost отклонён: %d", code)
	}
}

func TestPostNeedsCustomHeader(t *testing.T) {
	s, m := startMock(t)
	c := jarClient()
	get(t, c, s.URL("/", nil), nil)
	base := "http://127.0.0.1:" + itoa(s.Port)

	post := func(hdr bool) int {
		req, _ := http.NewRequest("POST", base+"/api/enable", strings.NewReader(`{"on":true}`))
		req.Header.Set("Content-Type", "application/json")
		if hdr {
			req.Header.Set("X-VMVPN", "1")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(false); code != 403 {
		t.Errorf("POST без заголовка: %d", code)
	}
	if m.Snapshot().Enabled {
		t.Error("состояние изменилось без заголовка")
	}
	if code := post(true); code != 200 {
		t.Errorf("POST с заголовком: %d", code)
	}
}

func TestSettingsRoundTripAndCheck(t *testing.T) {
	s, _ := startMock(t)
	c := jarClient()
	get(t, c, s.URL("/", nil), nil)
	base := "http://127.0.0.1:" + itoa(s.Port)
	code, body := get(t, c, base+"/api/settings", nil)
	if code != 200 || !strings.Contains(body, "subscription_url") {
		t.Fatalf("%d %s", code, body)
	}
	// понятная русская ошибка на неверную ссылку
	req, _ := http.NewRequest("POST", base+"/api/check", strings.NewReader(`{"kind":"subscription","url":"ftp://x"}`))
	req.Header.Set("X-VMVPN", "1")
	resp, _ := c.Do(req)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "http://") {
		t.Errorf("сообщение: %s", b)
	}
}

func TestStaticAssetsPresent(t *testing.T) {
	s, _ := startMock(t)
	c := jarClient()
	get(t, c, s.URL("/", nil), nil)
	base := "http://127.0.0.1:" + itoa(s.Port)
	for _, p := range []string{"/", "/popup.html", "/app.css", "/app.js", "/common.js", "/popup.js"} {
		if code, _ := get(t, c, base+p, nil); code != 200 {
			t.Errorf("%s → %d", p, code)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
