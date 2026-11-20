package geo

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func varint(n int) []byte {
	var b []byte
	for n >= 0x80 {
		b = append(b, byte(n)|0x80)
		n >>= 7
	}
	return append(b, byte(n))
}

// fakeGeoIP строит минимальный geoip.dat: список GeoIP с кодами и большим «хвостом».
func fakeGeoIP(codes ...string) []byte {
	var out []byte
	for _, c := range codes {
		msg := append([]byte{0x0a, byte(len(c))}, c...) // поле 1: country_code
		out = append(out, 0x0a)
		out = append(out, varint(len(msg))...)
		out = append(out, msg...)
	}
	pad := make([]byte, 120<<10)
	out = append(out, 0x12) // поле 2: игнорируется
	out = append(out, varint(len(pad))...)
	return append(out, pad...)
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func serve(t *testing.T, files map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if strings.HasSuffix(p, ".sha256sum") {
			name := strings.TrimSuffix(p, ".sha256sum")
			if b, ok := files[name]; ok {
				w.Write([]byte(sum(b) + "  " + name + "\n"))
				return
			}
		} else if b, ok := files[p]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestUpdateInstallsVerifiesAndSkipsUnchanged(t *testing.T) {
	data := t.TempDir()
	install := t.TempDir()
	files := map[string][]byte{
		"geoip.dat":   fakeGeoIP("private", "cn", "ru", "us"),
		"geosite.dat": make([]byte, 150<<10),
	}
	srv := serve(t, files)
	old := Sources
	Sources = []string{srv.URL + "/"}
	defer func() { Sources = old }()

	if got := AssetDir(data, install); got != install {
		t.Fatalf("до обновления ожидался каталог установки, а не %s", got)
	}
	changed, err := Update(t.Context(), data, t.Logf)
	if err != nil || !changed {
		t.Fatalf("первое обновление: changed=%v err=%v", changed, err)
	}
	if got := AssetDir(data, install); got != Dir(data) {
		t.Fatalf("после обновления ожидался %s, а не %s", Dir(data), got)
	}
	// повтор: ничего не изменилось
	changed, err = Update(t.Context(), data, t.Logf)
	if err != nil || changed {
		t.Fatalf("повторное обновление: changed=%v err=%v", changed, err)
	}
	// новая версия geosite
	files["geosite.dat"] = append(make([]byte, 150<<10), 1)
	changed, err = Update(t.Context(), data, t.Logf)
	if err != nil || !changed {
		t.Fatalf("обновление geosite: changed=%v err=%v", changed, err)
	}
	if Due(data, time.Now()) {
		t.Fatal("сразу после проверки обновление не должно быть «пора»")
	}
	if !Due(data, time.Now().Add(25*time.Hour)) {
		t.Fatal("через сутки должно быть «пора»")
	}
}

func TestUpdateRejectsBadChecksumAndGarbage(t *testing.T) {
	data := t.TempDir()
	good := fakeGeoIP("private", "cn", "ru")
	// сервер врёт про контрольную сумму
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256sum") {
			w.Write([]byte(strings.Repeat("a", 64) + "  x"))
			return
		}
		w.Write(good)
	}))
	defer bad.Close()
	old := Sources
	defer func() { Sources = old }()
	Sources = []string{bad.URL + "/"}
	if _, err := Update(t.Context(), data, nil); err == nil || !strings.Contains(err.Error(), "контрольная сумма") {
		t.Fatalf("ожидалась ошибка контрольной суммы, получено %v", err)
	}
	if _, err := os.Stat(filepath.Join(Dir(data), "geoip.dat")); err == nil {
		t.Fatal("повреждённый файл не должен быть установлен")
	}
	if m := LoadMeta(data); m.Error == "" {
		t.Fatal("ошибка должна попасть в meta.json")
	}

	// контрольная сумма верна, но файл — не geoip
	junk := make([]byte, 200<<10)
	srv := serve(t, map[string][]byte{"geoip.dat": junk, "geosite.dat": junk})
	Sources = []string{srv.URL + "/"}
	if _, err := Update(t.Context(), data, nil); err == nil {
		t.Fatal("мусор вместо geoip.dat должен быть отклонён")
	}
	if AssetDir(data, "inst") != "inst" {
		t.Fatal("после неудачи нужно остаться на встроенных файлах")
	}
}

func TestMirrorFallback(t *testing.T) {
	data := t.TempDir()
	files := map[string][]byte{"geoip.dat": fakeGeoIP("private", "cn", "ru"), "geosite.dat": make([]byte, 150<<10)}
	good := serve(t, files)
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	old := Sources
	defer func() { Sources = old }()
	Sources = []string{dead.URL + "/", good.URL + "/"}
	if changed, err := Update(t.Context(), data, t.Logf); err != nil || !changed {
		t.Fatalf("зеркало должно выручить: changed=%v err=%v", changed, err)
	}
}
