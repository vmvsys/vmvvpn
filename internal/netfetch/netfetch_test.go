package netfetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGetLimitsAndStatus(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 3000)))
	}))
	defer big.Close()
	if _, err := Get(context.Background(), big.URL, Options{MaxBytes: 1000}); err == nil || !strings.Contains(err.Error(), "слишком большой") {
		t.Errorf("лимит размера: %v", err)
	}
	b, err := Get(context.Background(), big.URL, Options{MaxBytes: 10000})
	if err != nil || len(b) != 3000 {
		t.Errorf("обычная загрузка: %d %v", len(b), err)
	}

	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	_, err = Get(context.Background(), notFound.URL+"/secret-token-xyz", Options{})
	if err == nil || !strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "secret-token-xyz") {
		t.Errorf("404: %v", err)
	}
}

func TestGetTimeoutAndValidate(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(2 * time.Second) }))
	defer slow.Close()
	_, err := Get(context.Background(), slow.URL, Options{Timeout: 300 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "не ответил") {
		t.Errorf("таймаут: %v", err)
	}
	for _, bad := range []string{"", "ftp://a/b", "file:///etc/hosts", "http://", "javascript:alert(1)"} {
		if Validate(bad) == nil {
			t.Errorf("%q должна быть отклонена", bad)
		}
	}
	if Validate("https://example.com/x?y=1") != nil {
		t.Error("нормальная ссылка отклонена")
	}
}

func TestRedirectToOtherSchemeBlocked(t *testing.T) {
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "ftp://127.0.0.1/x", http.StatusFound)
	}))
	defer evil.Close()
	if _, err := Get(context.Background(), evil.URL, Options{}); err == nil {
		t.Error("перенаправление на ftp должно быть заблокировано")
	}
}

func TestMask(t *testing.T) {
	u := "https://panel.example.com:2096/sub/TOKEN123?x=SECRET"
	if got := MaskURL(u); got != "https://panel.example.com:2096/…" {
		t.Errorf("%s", got)
	}
	m := MaskText(`Get "`+u+`": EOF`, u)
	if strings.Contains(m, "TOKEN123") || strings.Contains(m, "SECRET") {
		t.Errorf("утечка: %s", m)
	}
}
