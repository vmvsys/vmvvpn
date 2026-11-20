package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"

	"vmvvpn/internal/geo"
)

func init() { geoStartDelay = time.Hour } // тесты не должны ходить за базами в сеть

func geoipBlob() []byte {
	var out []byte
	for _, c := range []string{"private", "cn", "ru"} {
		msg := append([]byte{0x0a, byte(len(c))}, c...)
		out = append(out, 0x0a, byte(len(msg)))
		out = append(out, msg...)
	}
	pad := make([]byte, 120<<10)
	out = append(out, 0x12, byte(len(pad)&0x7f|0x80), byte(len(pad)>>7&0x7f|0x80), byte(len(pad)>>14))
	return append(out, pad...)
}

// Базы обновляются сами, статус попадает в состояние, Xray берёт файлы из каталога обновления.
func TestGeoAutoUpdate(t *testing.T) {
	files := map[string][]byte{"geoip.dat": geoipBlob(), "geosite.dat": make([]byte, 150<<10)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if n, ok := strings.CutSuffix(p, ".sha256sum"); ok {
			s := sha256.Sum256(files[n])
			w.Write([]byte(hex.EncodeToString(s[:]) + "  " + n))
			return
		}
		if b, ok := files[p]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old := geo.Sources
	geo.Sources = []string{srv.URL + "/"}
	defer func() { geo.Sources = old }()

	data, inst := t.TempDir(), t.TempDir()
	g := New(Options{DataDir: data, InstallDir: inst, Version: "t"})
	if g.assetDir() != inst {
		t.Fatalf("до обновления — каталог установки, а не %s", g.assetDir())
	}
	changed, err := g.updateGeo(t.Context(), false)
	if err != nil || !changed {
		t.Fatalf("updateGeo: changed=%v err=%v", changed, err)
	}
	if g.assetDir() != geo.Dir(data) {
		t.Fatalf("после обновления Xray должен читать %s, а читает %s", geo.Dir(data), g.assetDir())
	}
	if st := g.Snapshot(); st.GeoUpdated.IsZero() || st.GeoError != "" {
		t.Fatalf("состояние: %+v", st)
	}
	// не пора — второй вызов ничего не делает
	if changed, _ := g.updateGeo(t.Context(), false); changed {
		t.Fatal("повторная проверка сразу не нужна")
	}
	// откат: если базы испортились, берём встроенные
	if err := os.WriteFile(filepath.Join(geo.Dir(data), "geoip.dat"), []byte("мусор"), 0o644); err != nil {
		t.Fatal(err)
	}
	if g.assetDir() != inst {
		t.Fatal("испорченные базы должны игнорироваться")
	}
}

func TestPingServerAndExitIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	rtt, ok := pingServer(t.Context(), ln.Addr().String())
	if !ok || rtt <= 0 || rtt > time.Second {
		t.Fatalf("пинг до локального сервера: %v %v", rtt, ok)
	}
	if _, ok := pingServer(t.Context(), "127.0.0.1:1"); ok {
		t.Fatal("закрытый порт не должен давать пинг")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("203.0.113.9\n")) }))
	defer srv.Close()
	old := ExitIPURLs
	ExitIPURLs = []string{srv.URL}
	defer func() { ExitIPURLs = old }()
	ip, ok := exitIPHTTP(t.Context())
	if !ok || ip.String() != "203.0.113.9" {
		t.Fatalf("внешний IP: %v %v", ip, ok)
	}
}

func TestIPv6BlockedWhenUnusable(t *testing.T) {
	old := ipv6Usable
	defer func() { ipv6Usable = old }()
	s := settings.Default()
	s.IPv6 = "proxy"
	ipv6Usable = func() bool { return true }
	if ipv6Blocked(s) {
		t.Fatal("при рабочем IPv6 и выбранной настройке «разрешить» блокировки быть не должно")
	}
	ipv6Usable = func() bool { return false }
	if !ipv6Blocked(s) {
		t.Fatal("без рабочего IPv6 блокировка включается сама, даже если в настройках IPv6 разрешён")
	}
	p := ParamsFrom(s, sub.Server{Remark: "x", Address: "a.example", Port: 443, ID: "11111111-2222-3333-4444-555555555555", Network: "raw", Security: "none"}, "", nil)
	if !p.IPv6Block || !p.IPv6Unusable {
		t.Fatalf("параметры генератора: %+v", p)
	}
}

func TestTrafficLoopCountsAndSpeed(t *testing.T) {
	oldFn, oldEvery := tunCounters, trafficEvery
	defer func() { tunCounters, trafficEvery = oldFn, oldEvery }()
	trafficEvery = 20 * time.Millisecond
	var rx, tx uint64
	tunCounters = func() (uint64, uint64, bool) { rx += 10_000; tx += 1_000; return rx, tx, true }

	dir := t.TempDir()
	g := New(Options{DataDir: dir, InstallDir: dir, Version: "t"})
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	g.trafficLoop(ctx)
	st := g.Snapshot()
	if !st.StatsOK || st.RxBytes < 30_000 || st.TxBytes < 3_000 || st.RxSpeed == 0 || st.TxSpeed == 0 {
		t.Fatalf("состояние: %+v", st)
	}
	if st.RxBytes != 10*st.TxBytes {
		t.Fatalf("загрузка и отправка перепутаны: rx=%d tx=%d", st.RxBytes, st.TxBytes)
	}
	g.resetTraffic()
	if g.totRx != 0 || g.totTx != 0 {
		t.Fatal("счётчики сеанса должны обнуляться")
	}
	// адаптер создан заново (счётчики упали): не считаем отрицательную разницу
	rx, tx = 1_000_000, 1_000_000
	n := 0
	tunCounters = func() (uint64, uint64, bool) {
		n++
		if n > 2 {
			return 5, 5, true
		}
		return rx, tx, true
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel2()
	g.trafficLoop(ctx2)
	if g.totRx > 1_000_000 {
		t.Fatalf("после сброса счётчиков адаптера итог не должен взлетать: %d", g.totRx)
	}
}

// Результат проверки конфига Xray переживает перезапуск службы (после перезагрузки ждать 5–30 с не нужно),
// но теряется, если сменился xray или базы geo.
func TestTestedConfigsPersistAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	inst := t.TempDir()
	if err := os.WriteFile(filepath.Join(inst, xrayName()), []byte("xray v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	g := New(Options{DataDir: dir, InstallDir: inst, Version: "t"})
	if g.configTested("abc") {
		t.Fatal("в начале ничего не проверено")
	}
	g.markTested("abc")
	if !g.configTested("abc") {
		t.Fatal("проверенный конфиг должен запоминаться")
	}
	// «перезагрузка»: новая служба поднимает список с диска
	g2 := New(Options{DataDir: dir, InstallDir: inst, Version: "t"})
	if !g2.configTested("abc") {
		t.Fatal("результат проверки должен переживать перезапуск")
	}
	if g2.configTested("other") {
		t.Fatal("другой конфиг не проверялся")
	}
	// обновили xray — проверки недействительны
	if err := os.WriteFile(filepath.Join(inst, xrayName()), []byte("xray v2 — другой размер"), 0o755); err != nil {
		t.Fatal(err)
	}
	if g2.configTested("abc") {
		t.Fatal("после смены xray конфиг нужно проверить заново")
	}
}
