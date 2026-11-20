package rules

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const confV1 = "[General]\nipv6 = false\n[Rule]\nRULE-SET,%s/set.list,PROXY\nDOMAIN-SUFFIX,a.example,DIRECT\nFINAL,DIRECT\n"
const confV2 = "[General]\nipv6 = false\n[Rule]\nRULE-SET,%s/set.list,PROXY\nDOMAIN-SUFFIX,a.example,DIRECT\nDOMAIN-SUFFIX,b.example,PROXY\nFINAL,DIRECT\n"

type fakeSite struct {
	srv   *httptest.Server
	conf  atomic.Value // string
	set   atomic.Value
	down  atomic.Bool
	calls atomic.Int32
}

func newSite(t *testing.T, conf string) *fakeSite {
	f := &fakeSite{}
	f.set.Store("DOMAIN-SUFFIX,tg.example\nIP-CIDR,10.1.0.0/16,no-resolve\n")
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if f.down.Load() {
			http.Error(w, "boom", 503)
			return
		}
		switch r.URL.Path {
		case "/proxy.conf":
			w.Write([]byte(strings.ReplaceAll(f.conf.Load().(string), "%s", f.srv.URL)))
		case "/set.list":
			w.Write([]byte(f.set.Load().(string)))
		default:
			http.NotFound(w, r)
		}
	}))
	f.conf.Store(conf)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSite) url() string { return f.srv.URL + "/proxy.conf" }

func newMgr(t *testing.T) *Manager {
	return NewManager(t.TempDir(), func() Options { return Options{} }, t.Logf)
}

func TestManagerAppliesOnlyWhenChanged(t *testing.T) {
	site := newSite(t, strings.ReplaceAll(confV1, "%s", "%s"))
	m := newMgr(t)
	ctx := context.Background()

	changed, err := m.Refresh(ctx, site.url())
	if err != nil || !changed {
		t.Fatalf("первое применение: changed=%v err=%v", changed, err)
	}
	h1 := m.Active().Hash
	st := m.Status()
	if !st.Active || st.LastOK.IsZero() || st.Applied == 0 {
		t.Errorf("статус: %+v", st)
	}

	changed, err = m.Refresh(ctx, site.url())
	if err != nil || changed {
		t.Fatalf("без изменений Xray перезапускать не нужно: changed=%v err=%v", changed, err)
	}
	if m.Active().Hash != h1 {
		t.Error("хэш изменился без изменений правил")
	}

	// изменился список правил — перезапуск нужен
	site.set.Store("DOMAIN-SUFFIX,tg.example\nDOMAIN-SUFFIX,new.example\n")
	if changed, err = m.Refresh(ctx, site.url()); err != nil || !changed {
		t.Fatalf("изменение списка: changed=%v err=%v", changed, err)
	}
	// изменился сам конфиг
	site.conf.Store(confV2)
	if changed, err = m.Refresh(ctx, site.url()); err != nil || !changed {
		t.Fatalf("изменение конфига: changed=%v err=%v", changed, err)
	}
}

func TestManagerBrokenConfigKeepsWorking(t *testing.T) {
	site := newSite(t, confV1)
	m := newMgr(t)
	ctx := context.Background()
	if _, err := m.Refresh(ctx, site.url()); err != nil {
		t.Fatal(err)
	}
	good := m.Active().Hash

	for name, body := range map[string]string{
		"html":     "<html>502 Bad Gateway</html>",
		"empty":    "",
		"no-rules": "[General]\nipv6=false\n",
	} {
		site.conf.Store(body)
		changed, err := m.Refresh(ctx, site.url())
		if err == nil || changed {
			t.Errorf("%s: ожидалась ошибка без смены правил (changed=%v err=%v)", name, changed, err)
		}
		if m.Active() == nil || m.Active().Hash != good {
			t.Errorf("%s: рабочие правила потеряны", name)
		}
		if st := m.Status(); st.LastError == "" || !st.Active {
			t.Errorf("%s: статус: %+v", name, st)
		}
	}
	// после ошибок и починки сайта всё применяется снова
	site.conf.Store(confV2)
	if changed, err := m.Refresh(ctx, site.url()); err != nil || !changed {
		t.Errorf("восстановление: changed=%v err=%v", changed, err)
	}
}

func TestManagerOfflineUsesCache(t *testing.T) {
	site := newSite(t, confV1)
	dir := t.TempDir()
	mk := func() *Manager { return NewManager(dir, func() Options { return Options{} }, t.Logf) }
	m := mk()
	ctx := context.Background()
	if _, err := m.Refresh(ctx, site.url()); err != nil {
		t.Fatal(err)
	}
	h := m.Active().Hash

	// сайт лёг: обновление не ломает правила и не требует перезапуска
	site.down.Store(true)
	changed, err := m.Refresh(ctx, site.url())
	if err != nil || changed {
		t.Fatalf("оффлайн: changed=%v err=%v", changed, err)
	}
	if st := m.Status(); !st.FromCache || st.LastError == "" {
		t.Errorf("статус оффлайн: %+v", st)
	}

	// перезапуск службы без сети: правила поднимаются из кэша
	m2 := mk()
	m2.LoadCached(ctx, site.url())
	if m2.Active() == nil || m2.Active().Hash != h {
		t.Fatal("правила не поднялись из кэша")
	}

	// чужая ссылка кэш не использует
	m3 := mk()
	if _, err := m3.Refresh(ctx, site.srv.URL+"/other.conf"); err == nil {
		t.Error("для другой ссылки без сети ожидалась ошибка")
	}
}

func TestManagerValidatorRejects(t *testing.T) {
	site := newSite(t, confV1)
	m := newMgr(t)
	m.SetValidator(func(ctx context.Context, c *Compiled) error { return errors.New("failed to load geoip:zz") })
	changed, err := m.Refresh(context.Background(), site.url())
	if err == nil || changed || m.Active() != nil {
		t.Fatalf("валидатор должен остановить применение: changed=%v err=%v", changed, err)
	}
	if !strings.Contains(err.Error(), "Xray не принял") {
		t.Errorf("сообщение: %v", err)
	}
}

func TestManagerBadURLAndClear(t *testing.T) {
	m := newMgr(t)
	for _, u := range []string{"ftp://x/y", "file:///etc/passwd", "not a url", "http://"} {
		if _, err := m.Refresh(context.Background(), u); err == nil {
			t.Errorf("ссылка %q должна быть отклонена", u)
		}
	}
	site := newSite(t, confV1)
	if _, err := m.Refresh(context.Background(), site.url()); err != nil {
		t.Fatal(err)
	}
	changed, err := m.Refresh(context.Background(), "")
	if err != nil || !changed || m.Active() != nil {
		t.Errorf("очистка ссылки: changed=%v err=%v", changed, err)
	}
}

func TestManagerErrorsDoNotLeakSecrets(t *testing.T) {
	m := newMgr(t)
	secret := "http://127.0.0.1:1/secret-token-abc123/proxy.conf?key=TOPSECRET"
	_, err := m.Refresh(context.Background(), secret)
	if err == nil {
		t.Fatal("ожидалась ошибка")
	}
	for _, leak := range []string{"secret-token-abc123", "TOPSECRET"} {
		if strings.Contains(err.Error(), leak) || strings.Contains(m.Status().LastError, leak) {
			t.Errorf("секрет %q попал в сообщение: %v / %s", leak, err, m.Status().LastError)
		}
	}
}
