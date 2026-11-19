// Package guard — надзиратель: держит запущенным Xray с TUN, обновляет подписку,
// проверяет работоспособность туннеля и при сбоях перезапускает или меняет сервер.
package guard

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
	"vmvvpn/internal/xcfg"
)

// Options — параметры надзирателя.
type Options struct {
	InstallDir string // здесь лежат xray.exe, wintun.dll, geoip.dat, geosite.dat
	DataDir    string // settings.json, кэш подписки, журналы, state.json
	Version    string
	Log        *log.Logger
}

// Guard — надзиратель.
type Guard struct {
	opt Options

	mu    sync.Mutex
	state State

	idx         int  // смещение выбранного сервера (для ротации)
	probeStreak int  // подряд завершённых из-за проверки сессий
	methodKey   bool // какой вариант ключа транспорта принял Xray
	lastFetch   time.Time
	resume      <-chan struct{} // сигнал выхода из сна от менеджера служб (Windows)
}

// SetResume подключает источник событий выхода из сна (от менеджера служб).
func (g *Guard) SetResume(ch <-chan struct{}) { g.resume = ch }

// New создаёт надзирателя.
func New(o Options) *Guard {
	if o.Log == nil {
		o.Log = log.Default()
	}
	return &Guard{opt: o}
}

func (g *Guard) logf(format string, a ...any) { g.opt.Log.Printf(format, a...) }

func (g *Guard) settingsPath() string { return filepath.Join(g.opt.DataDir, "settings.json") }

func xrayName() string {
	if isWindows {
		return "xray.exe"
	}
	return "xray"
}

type endReason int

const (
	endCtx     endReason = iota // остановка службы
	endExit                     // Xray завершился сам
	endConfig                   // не удалось подготовить/запустить
	endProbe                    // туннель не отвечает
	endRefresh                  // изменилась подписка или настройки
	endResume                   // выход из сна
	endNetwork                  // сменилась сеть
)

type sessionResult struct {
	reason  endReason
	lived   time.Duration
	healthy bool
}

// Run работает, пока контекст не отменён.
func (g *Guard) Run(ctx context.Context) {
	g.logf("VMVVPN %s запущен", g.opt.Version)
	fast := 0
	for ctx.Err() == nil {
		s, err := settings.Load(g.settingsPath())
		if err != nil {
			g.logf("%v — используются настройки по умолчанию", err)
		}
		servers := g.loadServers(ctx, s, false)
		g.update(func(st *State) { st.Servers = len(servers) })
		if len(servers) == 0 {
			g.fail("нет серверов: проверьте subscription_url в settings.json")
			if !sleep(ctx, 30*time.Second) {
				break
			}
			continue
		}

		srv := Pick(servers, s.PreferredServer, g.idx)
		res := g.session(ctx, s, srv)
		g.update(func(st *State) { st.Running = false; st.Healthy = false; st.PID = 0 })

		switch res.reason {
		case endCtx:
			g.logf("служба остановлена")
			return
		case endProbe:
			g.probeStreak++
			if g.probeStreak%2 == 0 {
				g.idx++
				g.logf("туннель не отвечает повторно — переключаюсь на следующий сервер")
			}
			fast = 0
			sleep(ctx, 3*time.Second)
		case endRefresh, endResume, endNetwork:
			if res.healthy {
				g.probeStreak = 0
			}
			fast = 0
			sleep(ctx, 4*time.Second)
		default: // endExit, endConfig
			if res.lived < 30*time.Second {
				fast++
			} else {
				fast = 0
			}
			if fast >= 3 {
				g.idx++
				fast = 0
				g.logf("три быстрых сбоя подряд — переключаюсь на следующий сервер")
			}
			wait := time.Duration(min(fast*5+3, 60)) * time.Second
			if res.reason == endConfig {
				wait = 30 * time.Second
			}
			sleep(ctx, wait)
		}
	}
}

// ParamsFrom собирает параметры генератора конфига из настроек.
func ParamsFrom(s settings.Settings, srv sub.Server, connect string) xcfg.Params {
	return xcfg.Params{
		Server:        srv,
		ConnectAddr:   connect,
		BypassRU:      s.BypassRU,
		BypassDomains: s.BypassDomains,
		IPv6Block:     s.IPv6 == "block",
		BlockQUIC:     s.BlockQUIC,
		BlockDNSLeak:  s.BlockDNSLeak,
		TunDNS:        s.TunDNS,
		LogLevel:      s.LogLevel,
	}
}

// Pick выбирает сервер: сначала предпочитаемые, затем остальные; idx — смещение для ротации.
func Pick(servers []sub.Server, preferred string, idx int) sub.Server {
	p := strings.ToLower(strings.TrimSpace(preferred))
	ordered := make([]sub.Server, 0, len(servers))
	match := func(s sub.Server) bool { return p != "" && strings.Contains(strings.ToLower(s.Remark), p) }
	for _, s := range servers {
		if match(s) {
			ordered = append(ordered, s)
		}
	}
	for _, s := range servers {
		if !match(s) {
			ordered = append(ordered, s)
		}
	}
	if idx < 0 {
		idx = 0
	}
	return ordered[idx%len(ordered)]
}

// ---------- подписка ----------

func (g *Guard) loadServers(ctx context.Context, s settings.Settings, force bool) []sub.Server {
	if s.SubscriptionURL != "" {
		cache := filepath.Join(g.opt.DataDir, "subscription.cache")
		fi, statErr := os.Stat(cache)
		stale := statErr != nil || time.Since(fi.ModTime()) > time.Duration(s.RefreshMinutes)*time.Minute
		if (force || stale) && time.Since(g.lastFetch) > 45*time.Second {
			g.lastFetch = time.Now()
			servers, err := g.fetchAndCache(ctx, s, cache)
			if err == nil {
				return servers
			}
			g.logf("обновление подписки (%s) не удалось: %v", sub.MaskURL(s.SubscriptionURL), err)
			g.update(func(st *State) { st.LastError = "подписка не обновилась: " + err.Error() })
		}
		if body, err := os.ReadFile(cache); err == nil {
			if res, err := sub.Decode(body); err == nil {
				return res.Servers
			}
		}
	}
	return parseLinks(s.Links)
}

func (g *Guard) fetchAndCache(ctx context.Context, s settings.Settings, cache string) ([]sub.Server, error) {
	body, err := sub.Fetch(ctx, s.SubscriptionURL)
	if err != nil {
		return nil, err
	}
	res, err := sub.Decode(body)
	if err != nil {
		return nil, err
	}
	for _, sk := range res.Skipped {
		g.logf("пропущено: %s", sk)
	}
	if err := settings.WriteFileAtomic(cache, body, 0o600); err != nil {
		g.logf("не удалось сохранить кэш подписки: %v", err)
	}
	g.logf("подписка обновлена: серверов %d", len(res.Servers))
	g.update(func(st *State) { st.LastRefresh = time.Now(); st.Servers = len(res.Servers) })
	return res.Servers, nil
}

func parseLinks(links []string) []sub.Server {
	var out []sub.Server
	for _, l := range links {
		if srv, err := sub.ParseLink(l); err == nil {
			out = append(out, srv)
		}
	}
	return out
}

// ---------- подготовка конфига ----------

func (g *Guard) prepCmd(cmd *exec.Cmd) {
	cmd.Dir = g.opt.InstallDir
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+g.opt.InstallDir)
	hideWindow(cmd)
}

func (g *Guard) testConfig(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(g.opt.InstallDir, xrayName()), "run", "-test", "-c", path)
	g.prepCmd(cmd)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// prepareConfig собирает конфиг и проверяет его самим Xray (xray run -test).
// Если проверка не проходит, пробует запасные варианты: другое имя ключа транспорта
// и режим без geoip.dat.
func (g *Guard) prepareConfig(ctx context.Context, s settings.Settings, srv sub.Server, connect string) (string, error) {
	path := filepath.Join(g.opt.DataDir, "xray.json")
	type variant struct{ method, noGeo bool }
	first := g.methodKey
	variants := []variant{{first, false}, {!first, false}}
	if s.BypassRU {
		variants = append(variants, variant{first, true}, variant{!first, true})
	}
	var lastErr error
	for _, v := range variants {
		p := ParamsFrom(s, srv, connect)
		p.UseMethodKey = v.method
		p.NoGeo = v.noGeo
		data, err := xcfg.Build(p)
		if err != nil {
			return "", err
		}
		if err := settings.WriteFileAtomic(path, data, 0o600); err != nil {
			return "", err
		}
		out, err := g.testConfig(ctx, path)
		if err == nil {
			if v.method != g.methodKey {
				g.logf("Xray принял вариант ключа транспорта method=%v", v.method)
			}
			g.methodKey = v.method
			if v.noGeo {
				g.logf("предупреждение: geoip.dat не читается, правило geoip:ru отключено")
			}
			return path, nil
		}
		lastErr = fmt.Errorf("проверка конфига: %v: %s", err, tail(out, 400))
	}
	return "", lastErr
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

// ResolveHost определяет IP сервера заранее, до поднятия туннеля.
func ResolveHost(ctx context.Context, host, resolver string) (string, error) {
	h := strings.Trim(host, "[]")
	if net.ParseIP(h) != nil {
		return h, nil
	}
	r := net.DefaultResolver
	if resolver != "" {
		if _, _, err := net.SplitHostPort(resolver); err != nil {
			resolver = net.JoinHostPort(resolver, "53")
		}
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "udp", resolver)
		}}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := r.LookupIPAddr(ctx, h)
	if err != nil {
		return "", fmt.Errorf("не удалось определить IP для %s: %w", h, err)
	}
	v6 := ""
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			return ip.IP.String(), nil
		}
		if v6 == "" {
			v6 = ip.IP.String()
		}
	}
	if v6 != "" {
		return v6, nil
	}
	return "", fmt.Errorf("у %s нет IP-адресов", h)
}

// ---------- сессия ----------

func (g *Guard) fail(msg string) {
	g.logf("%s", msg)
	g.update(func(st *State) { st.LastError = msg; st.Healthy = false })
}

func (g *Guard) session(ctx context.Context, s settings.Settings, srv sub.Server) sessionResult {
	start := time.Now()
	res := sessionResult{}
	finish := func(r endReason) sessionResult {
		res.reason = r
		res.lived = time.Since(start)
		return res
	}

	exe := filepath.Join(g.opt.InstallDir, xrayName())
	if _, err := os.Stat(exe); err != nil {
		g.fail("не найден " + xrayName() + " рядом с программой")
		return finish(endConfig)
	}
	if isWindows {
		if _, err := os.Stat(filepath.Join(g.opt.InstallDir, "wintun.dll")); err != nil {
			g.fail("не найден wintun.dll рядом с программой")
			return finish(endConfig)
		}
	}

	connect, err := ResolveHost(ctx, srv.Address, s.ServerResolver)
	if err != nil {
		g.fail(err.Error())
		return finish(endConfig)
	}
	cfgPath, err := g.prepareConfig(ctx, s, srv, connect)
	if err != nil {
		g.fail(err.Error())
		return finish(endConfig)
	}

	netBase := netSignature()
	settingsMod := fileModTime(g.settingsPath())

	lf := openAppend(filepath.Join(g.opt.DataDir, "logs", "xray.log"), 5<<20)
	cmd := exec.Command(exe, "run", "-c", cfgPath)
	g.prepCmd(cmd)
	if lf != nil {
		cmd.Stdout = lf
		cmd.Stderr = lf
		defer lf.Close()
	}
	if err := cmd.Start(); err != nil {
		g.fail(fmt.Sprintf("не удалось запустить Xray: %v", err))
		return finish(endConfig)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	g.logf("запущен Xray (pid %d): %s → %s", cmd.Process.Pid, srv.String(), connect)
	g.update(func(st *State) {
		st.Running, st.Healthy = true, false
		st.Server, st.Address = srv.Remark, fmt.Sprintf("%s:%d", srv.Address, srv.Port)
		st.PID, st.Since, st.LastError = cmd.Process.Pid, time.Now(), ""
	})
	stop := func() {
		_ = cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
	}

	const probeEvery = 20 * time.Second
	graceC := time.After(25 * time.Second)
	graceDone := false
	probeT := time.NewTicker(probeEvery)
	defer probeT.Stop()
	netT := time.NewTicker(5 * time.Second)
	defer netT.Stop()
	refreshT := time.NewTicker(time.Duration(s.RefreshMinutes) * time.Minute)
	defer refreshT.Stop()

	lastTick := time.Now().Round(0) // Round(0) убирает монотонные часы: считаем по настенным, они идут и во сне
	fails := 0
	netPending := ""

	for {
		select {
		case <-ctx.Done():
			stop()
			return finish(endCtx)

		case err := <-exited:
			g.fail(fmt.Sprintf("Xray завершился: %v (подробности в logs\\xray.log)", err))
			return finish(endExit)

		case <-g.resume:
			g.logf("система вышла из сна — перезапуск туннеля")
			stop()
			return finish(endResume)

		case <-graceC:
			graceDone = true
			graceC = nil

		case <-probeT.C:
			now := time.Now().Round(0)
			gap := now.Sub(lastTick)
			lastTick = now
			if gap > 3*probeEvery {
				g.logf("обнаружен выход из сна (пауза %s) — перезапуск туннеля", gap.Round(time.Second))
				stop()
				return finish(endResume)
			}
			if !graceDone {
				continue
			}
			if probe(ctx, s.ProbeURL) {
				if !res.healthy {
					g.logf("туннель работает")
				}
				res.healthy = true
				fails = 0
				g.update(func(st *State) { st.Healthy = true; st.LastError = "" })
			} else {
				fails++
				g.logf("проверка туннеля не прошла (%d из 3)", fails)
				g.update(func(st *State) { st.Healthy = false })
				if fails >= 3 {
					stop()
					return finish(endProbe)
				}
			}

		case <-netT.C:
			if m := fileModTime(g.settingsPath()); !m.Equal(settingsMod) {
				g.logf("settings.json изменён — перезапуск с новыми настройками")
				stop()
				return finish(endRefresh)
			}
			sig := netSignature()
			if sig == netBase {
				netPending = ""
				continue
			}
			if sig == netPending {
				g.logf("сеть изменилась — перезапуск туннеля")
				stop()
				return finish(endNetwork)
			}
			netPending = sig

		case <-refreshT.C:
			fresh := g.loadServers(ctx, s, true)
			if len(fresh) == 0 {
				continue
			}
			found := false
			for _, f := range fresh {
				if f.Key() == srv.Key() {
					found = true
					break
				}
			}
			if !found {
				g.logf("выбранный сервер изменился в подписке — перезапуск")
				stop()
				return finish(endRefresh)
			}
		}
	}
}

// probe возвращает true, если через туннель получен любой HTTP-ответ.
func probe(ctx context.Context, url string) bool {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSHandshakeTimeout: 6 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// netSignature — отпечаток физических сетевых интерфейсов (имя + IPv4). Меняется при смене Wi-Fi/кабеля.
func netSignature() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var parts []string
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		n := strings.ToLower(ifc.Name)
		if strings.Contains(n, "vmvvpn") || strings.Contains(n, "wintun") || strings.Contains(n, "tunnel") {
			continue
		}
		addrs, _ := ifc.Addrs()
		var v4 []string
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
					v4 = append(v4, ip4.String())
				}
			}
		}
		if len(v4) == 0 {
			continue
		}
		sort.Strings(v4)
		parts = append(parts, ifc.Name+"="+strings.Join(v4, ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func fileModTime(path string) time.Time {
	if fi, err := os.Stat(path); err == nil {
		return fi.ModTime()
	}
	return time.Time{}
}

// openAppend открывает файл для дозаписи, обрезая его, если он превысил max байт.
func openAppend(path string, max int64) *os.File {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if fi, err := os.Stat(path); err == nil && fi.Size() > max {
		flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil
	}
	return f
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
