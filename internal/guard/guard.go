// Package guard — надзиратель: держит запущенным Xray с TUN, обновляет подписку и правила,
// проверяет работоспособность туннеля и при сбоях перезапускает его или меняет сервер.
package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vmvvpn/internal/geo"
	"vmvvpn/internal/netfetch"
	"vmvvpn/internal/rules"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
	"vmvvpn/internal/xcfg"
)

// Тайминги надзирателя. В бою — значения по умолчанию; тесты ускоряют их.
var (
	backoffUnit  = time.Second      // единица ожидания между попытками (3 с, 4 с, 30 с … умножаются на неё)
	startupGrace = 30 * time.Second // сколько даём туннелю на подъём, не считая неудачи проверок
	fastProbe    = 3 * time.Second  // проверка, пока туннель поднимается
	retryProbe   = 5 * time.Second  // проверка после первой неудачи
	slowProbe    = 20 * time.Second // проверка здорового туннеля

	geoStartDelay = 90 * time.Second // первая проверка баз geo после старта службы
)

// Options — параметры надзирателя.
type Options struct {
	InstallDir string // здесь лежат xray.exe, wintun.dll, geoip.dat, geosite.dat
	DataDir    string // settings.json, кэши, журналы, state.json
	Version    string
	Log        *log.Logger
}

// Guard — надзиратель.
type Guard struct {
	opt Options

	mu    sync.Mutex
	state State

	cur   atomic.Value // settings.Settings, последние прочитанные (для опций правил)
	curK  atomic.Value // string, ключ сервера текущей сессии
	rules *rules.Manager
	ref   refresher

	testedMu sync.Mutex
	tested   map[string]bool // отпечатки конфигов, уже проверенных `xray run -test`

	geoMu sync.Mutex
	geo   map[string]bool // коды стран из geoip.dat (nil — ещё не загружены)

	totRx, totTx uint64        // объём трафика за сеанс (атомарно)
	srvList      atomic.Value  // []sub.Server: текущий список серверов подписки
	routes       *RouteJournal // журнал маршрутов (какие сайты куда пошли)
	lat          latencyCache
	idx          int // смещение выбранного сервера (для ротации)
	probeStreak  int
	failStreak   int // подряд неудачных сессий (для статуса «пробую другой сервер»)

	bg      sync.WaitGroup  // фоновые горутины: Run дожидается их при остановке
	resume  <-chan struct{} // выход из сна от менеджера служб (Windows)
	wake    chan struct{}   // настройки изменены
	restart chan struct{}   // правила/подписка изменились: перезапустить сессию
	kick    chan struct{}   // запустить обновление немедленно
}

// New создаёт надзирателя.
func New(o Options) *Guard {
	if o.Log == nil {
		o.Log = log.Default()
	}
	g := &Guard{
		opt:     o,
		wake:    make(chan struct{}, 1),
		restart: make(chan struct{}, 1),
		kick:    make(chan struct{}, 1),
	}
	g.cur.Store(settings.Default())
	g.curK.Store("")
	g.routes = NewRouteJournal(routeJournalPath(o.DataDir))
	g.loadTested()
	g.rules = rules.NewManager(filepath.Join(o.DataDir, "rules"), g.rulesOptions, g.logf)
	g.rules.SetValidator(g.validateRules)
	return g
}

// SetResume подключает источник событий выхода из сна (от менеджера служб).
func (g *Guard) SetResume(ch <-chan struct{}) { g.resume = ch }

func (g *Guard) logf(format string, a ...any) { g.opt.Log.Printf(format, a...) }

// Logf пишет в журнал службы.
func (g *Guard) Logf(format string, a ...any) { g.logf(format, a...) }

func (g *Guard) settingsPath() string { return filepath.Join(g.opt.DataDir, "settings.json") }

func (g *Guard) loadSettings() settings.Settings {
	s, err := settings.Load(g.settingsPath())
	if err != nil {
		g.logf("%v — используются настройки по умолчанию", err)
	}
	g.cur.Store(s)
	return s
}

func (g *Guard) curKey() string { return g.curK.Load().(string) }

func xrayName() string {
	if isWindows {
		return "xray.exe"
	}
	return "xray"
}

// spawn запускает фоновую задачу, которую Run дождётся при остановке.
func (g *Guard) spawn(f func()) {
	g.bg.Add(1)
	go func() {
		defer g.bg.Done()
		f()
	}()
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (g *Guard) requestRestart() { signal(g.restart) }

// ---------- правила ----------

func (g *Guard) rulesOptions() rules.Options {
	s := g.cur.Load().(settings.Settings)
	g.geoMu.Lock()
	if g.geo == nil {
		if codes, err := rules.LoadGeoIPCodes(filepath.Join(g.assetDir(), "geoip.dat")); err == nil {
			g.geo = codes
		}
	}
	codes := g.geo
	g.geoMu.Unlock()
	opt := rules.Options{IPv6Block: ipv6Blocked(s), BlockQUIC: s.BlockQUIC, FallbackDNS: s.TunDNS}
	if codes != nil {
		opt.GeoIPKnown = func(c string) bool { return codes[c] }
	}
	return opt
}

// validateRules проверяет готовые правила настоящим Xray (xray run -test) на фиктивном сервере.
func (g *Guard) validateRules(ctx context.Context, c *rules.Compiled) error {
	if _, err := os.Stat(filepath.Join(g.opt.InstallDir, xrayName())); err != nil {
		return nil // Xray не установлен (разработка): проверка невозможна
	}
	srv, err := sub.ParseLink("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=reality&pbk=wyrTc-dGaBvkzL1GmgYqrcwPKHuiFxUeD1dnzHFRHE8&sid=ab12&sni=www.example.com#check")
	if err != nil {
		return err
	}
	s := g.cur.Load().(settings.Settings)
	data, err := xcfg.Build(ParamsFrom(s, srv, srv.Address, c))
	if err != nil {
		return err
	}
	path := filepath.Join(g.opt.DataDir, "xray-check.json")
	if err := settings.WriteFileAtomic(path, data, 0o600); err != nil {
		return err
	}
	defer os.Remove(path)
	out, err := g.testConfig(ctx, path)
	if err != nil {
		return fmt.Errorf("%v: %s", err, tail(out, 300))
	}
	return nil
}

// ---------- главный цикл ----------

type endReason int

const (
	endCtx     endReason = iota // остановка службы
	endExit                     // Xray завершился сам
	endConfig                   // не удалось подготовить или запустить
	endProbe                    // туннель не отвечает
	endRefresh                  // изменились подписка, правила или настройки
	endResume                   // выход из сна
	endNetwork                  // сменилась сеть
	endDisable                  // пользователь выключил VPN
)

type sessionResult struct {
	reason  endReason
	lived   time.Duration
	healthy bool
}

// Run работает, пока контекст не отменён.
func (g *Guard) Run(ctx context.Context) {
	g.logf("VMVVPN %s запущен", g.opt.Version)
	s := g.loadSettings()
	g.update(func(st *State) { st.Enabled = s.Enabled; st.Phase = PhaseOff; st.SubURLSet = s.SubscriptionURL != "" })
	g.rules.LoadCached(ctx, s.RulesURL)
	g.loadServers(ctx, s, fetchCacheOnly)

	defer g.bg.Wait()
	g.spawn(func() { g.refreshLoop(ctx) })
	g.spawn(func() { g.geoLoop(ctx) })
	g.spawn(func() { g.routeFlushLoop(ctx) })
	fast := 0
	first := true
	for ctx.Err() == nil {
		s = g.loadSettings()
		g.update(func(st *State) {
			st.Enabled, st.PreferredSrv = s.Enabled, s.PreferredServer
			st.SubURLSet = s.SubscriptionURL != ""
			st.IPv6Mode = ipv6Mode(s)
			st.Mode, st.Notify = s.Mode, s.Notify
		})
		if !s.Enabled {
			g.resetTraffic()
			g.update(func(st *State) {
				st.Phase, st.Running, st.Healthy, st.PID, st.Attempts, st.LastError = PhaseOff, false, false, 0, 0, ""
				st.ExitIP, st.PingMS = "", 0
				st.RxBytes, st.TxBytes, st.RxSpeed, st.TxSpeed = 0, 0, 0, 0
			})
			g.idle(ctx)
			continue
		}

		// первый запуск без кэша: подписка и правила нужны до подъёма туннеля (сейчас он ещё выключен — загрузка прямая)
		if first {
			first = false
			if g.loadServers(ctx, s, fetchCacheOnly); g.Snapshot().Servers == 0 || (s.RulesURL != "" && g.rules.Active() == nil) {
				ictx, cancel := context.WithTimeout(ctx, 40*time.Second)
				g.refreshAll(ictx, s, g.Snapshot().Servers == 0, s.RulesURL != "" && g.rules.Active() == nil, false)
				cancel()
			}
		}

		servers := g.loadServers(ctx, s, fetchIfStale)
		if len(servers) == 0 {
			msg := "нет серверов: проверьте ссылку подписки"
			if s.SubscriptionURL == "" {
				msg = "не указана ссылка на подписку"
			}
			g.fail(msg)
			g.update(func(st *State) { st.Phase = PhaseError })
			if !g.waitEvent(ctx, 30*backoffUnit) {
				return
			}
			continue
		}

		if strings.TrimSpace(s.PreferredServer) == "" {
			servers = g.autoOrder(ctx, servers) // «Автоматически»: ближайший живой сервер первым
		}
		srv := Pick(servers, s.PreferredServer, g.idx)
		g.update(func(st *State) { st.Phase = PhaseConnecting })
		res := g.session(ctx, s, srv)
		g.curK.Store("")
		g.update(func(st *State) {
			st.Running = false
			st.Healthy = false
			st.PID = 0
			st.ExitIP, st.PingMS = "", 0
			st.RxSpeed, st.TxSpeed = 0, 0
		})

		switch res.reason {
		case endCtx:
			g.logf("служба остановлена")
			return
		case endDisable:
			g.logf("туннель остановлен (VPN выключен)")
			g.failStreak = 0
			continue
		case endProbe:
			g.probeStreak++
			g.failStreak++
			if g.probeStreak%2 == 0 {
				g.idx++
				g.logf("туннель не отвечает повторно — переключаюсь на следующий сервер")
			}
			fast = 0
			g.setAttempts()
			g.waitEvent(ctx, 3*backoffUnit)
		case endRefresh, endResume, endNetwork:
			if res.healthy {
				g.probeStreak, g.failStreak = 0, 0
			}
			fast = 0
			g.waitEvent(ctx, 4*backoffUnit)
		default: // endExit, endConfig
			g.failStreak++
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
			g.setAttempts()
			wait := time.Duration(min(fast*5+3, 60)) * backoffUnit
			if res.reason == endConfig {
				wait = 30 * backoffUnit
			}
			g.waitEvent(ctx, wait)
		}
	}
}

func (g *Guard) setAttempts() {
	n := g.failStreak
	g.update(func(st *State) { st.Attempts = n })
}

// waitEvent ждёт таймаут, смену настроек или остановку; false — остановка службы.
func (g *Guard) waitEvent(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-g.wake:
	case <-g.restart:
	}
	return true
}

// idle ждёт, пока VPN выключен: обновления продолжаются в фоне (refreshLoop), здесь только ожидание.
func (g *Guard) idle(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-g.wake:
	case <-g.restart:
	}
}

// ipv6Usable определяет, есть ли у компьютера работающий выход в IPv6 (в тестах подменяется).
var ipv6Usable = netfetch.HasGlobalIPv6

// ipv6Blocked: IPv6 блокируется, если так выбрано в настройках или если рабочего IPv6 у компьютера нет.
func ipv6Mode(s settings.Settings) string {
	switch {
	case s.IPv6 == "block":
		return "block"
	case !ipv6Usable():
		return "block-auto"
	}
	return "allow"
}

func ipv6Blocked(s settings.Settings) bool { return s.IPv6 == "block" || !ipv6Usable() }

// ParamsFrom собирает параметры генератора конфига из настроек.
// directDNS возвращает DNS провайдера для прямых доменов (в тестах подменяется).
var directDNS = netfetch.PhysicalDNSServers

func ParamsFrom(s settings.Settings, srv sub.Server, connect string, r *rules.Compiled) xcfg.Params {
	return xcfg.Params{
		Server:        srv,
		ConnectAddr:   connect,
		BypassRU:      s.BypassRU,
		BypassDomains: s.BypassDomains,
		DirectDNS:     directDNS(),
		Mode:          s.Mode,
		KillSwitch:    s.KillSwitch,
		RouteLog:      s.RouteLog,
		IPv6Block:     ipv6Blocked(s),
		IPv6Unusable:  !ipv6Usable(),
		BlockQUIC:     s.BlockQUIC,
		BlockDNSLeak:  s.BlockDNSLeak,
		TunDNS:        s.TunDNS,
		LogLevel:      s.LogLevel,
		UDPMode:       s.UDPMode,
		Rules:         r,
	}
}

// Pick выбирает сервер: сначала выбранный пользователем (точное имя), затем похожие по названию,
// затем остальные; idx — смещение для ротации при сбоях.
func Pick(servers []sub.Server, preferred string, idx int) sub.Server {
	p := strings.ToLower(strings.TrimSpace(preferred))
	ordered := make([]sub.Server, 0, len(servers))
	used := make([]bool, len(servers))
	if p != "" {
		for i, s := range servers {
			if strings.ToLower(strings.TrimSpace(s.Remark)) == p {
				ordered, used[i] = append(ordered, s), true
			}
		}
		for i, s := range servers {
			if !used[i] && strings.Contains(strings.ToLower(s.Remark), p) {
				ordered, used[i] = append(ordered, s), true
			}
		}
	}
	for i, s := range servers {
		if !used[i] {
			ordered = append(ordered, s)
		}
	}
	if idx < 0 {
		idx = 0
	}
	return ordered[idx%len(ordered)]
}

// ---------- подготовка конфига ----------

func (g *Guard) prepCmd(cmd *exec.Cmd) {
	cmd.Dir = g.opt.InstallDir
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+g.assetDir())
	hideWindow(cmd)
}

func (g *Guard) testConfig(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(g.opt.InstallDir, xrayName()), "run", "-test", "-c", path)
	g.prepCmd(cmd)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// prepareConfig собирает конфиг и проверяет его самим Xray (xray run -test).
// Если проверка не проходит из-за geoip.dat, повторяет без правила geoip:ru.
func (g *Guard) prepareConfig(ctx context.Context, s settings.Settings, srv sub.Server, connect string, r *rules.Compiled) (string, string, error) {
	path, key, err := g.prepareConfigOnce(ctx, s, srv, connect, r)
	if err != nil && g.assetDir() != g.opt.InstallDir {
		// Xray не принял обновлённые geoip/geosite: возвращаемся к файлам из установщика
		g.logf("Xray не принял обновлённые базы geo (%v) — откат на встроенные", err)
		_ = geo.Reset(g.opt.DataDir)
		g.reloadGeo()
		return g.prepareConfigOnce(ctx, s, srv, connect, r)
	}
	return path, key, err
}

func (g *Guard) prepareConfigOnce(ctx context.Context, s settings.Settings, srv sub.Server, connect string, r *rules.Compiled) (string, string, error) {
	path := filepath.Join(g.opt.DataDir, "xray.json")
	variants := []bool{false}
	if s.BypassRU && r == nil {
		variants = append(variants, true)
	}
	var lastErr error
	for _, noGeo := range variants {
		p := ParamsFrom(s, srv, connect, r)
		p.NoGeo = noGeo
		data, err := xcfg.Build(p)
		if err != nil {
			return "", "", err
		}
		if err := settings.WriteFileAtomic(path, data, 0o600); err != nil {
			return "", "", err
		}
		sum := sha256.Sum256(data)
		key := hex.EncodeToString(sum[:8])
		var out string
		var terr error
		if !g.configTested(key) { // тот же конфиг уже проверялся: повторная проверка (на большом списке правил — секунды) не нужна
			t0 := time.Now()
			out, terr = g.testConfig(ctx, path)
			if terr == nil {
				g.markTested(key)
				g.logf("конфиг проверен Xray за %s", time.Since(t0).Round(100*time.Millisecond))
			}
		}
		if terr == nil {
			if noGeo {
				g.logf("предупреждение: geoip.dat не читается, правило geoip:ru отключено")
			}
			return path, key, nil
		}
		lastErr = fmt.Errorf("проверка конфига: %v: %s", terr, tail(out, 400))
	}
	return "", "", lastErr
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

func (g *Guard) fail(msg string) {
	g.logf("%s", netfetch.MaskText(msg))
	g.update(func(st *State) { st.LastError = msg; st.Healthy = false })
}

// ---------- сессия ----------

func (g *Guard) xraySession(ctx context.Context, s settings.Settings, srv sub.Server) sessionResult {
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
		g.update(func(st *State) { st.Phase = PhaseError })
		return finish(endConfig)
	}
	if isWindows {
		if _, err := os.Stat(filepath.Join(g.opt.InstallDir, "wintun.dll")); err != nil {
			g.fail("не найден wintun.dll рядом с программой")
			g.update(func(st *State) { st.Phase = PhaseError })
			return finish(endConfig)
		}
	}

	connect, err := ResolveHost(ctx, srv.Address, s.ServerResolver)
	if err != nil {
		g.fail(err.Error())
		return finish(endConfig)
	}
	// сигналы, накопившиеся до этого момента, уже учтены: конфиг собирается из свежих данных
	for _, ch := range []chan struct{}{g.restart, g.wake} {
		select {
		case <-ch:
		default:
		}
	}
	activeRules := g.rules.Active()
	if activeRules != nil && !activeRules.IPv6Block && ipv6Blocked(s) && s.RulesURL != "" {
		// правила были собраны, когда IPv6 ещё считался рабочим: пересобираем из сохранённой копии с блокировкой
		g.logf("IPv6 недоступен — правила пересобираются с блокировкой IPv6")
		g.rules.LoadCached(ctx, s.RulesURL)
		activeRules = g.rules.Active()
	}
	if activeRules != nil && activeRules.DirectDNS {
		if d := directDNS(); len(d) > 0 {
			g.logf("dns-direct-system: прямые домены (%d) разрешаются DNS провайдера %s", len(activeRules.DirectDomains), strings.Join(d, ", "))
		} else {
			g.logf("dns-direct-system включён, но DNS провайдера определить не удалось: все домены разрешаются через VPN")
		}
	}
	if !ipv6Usable() {
		g.logf("рабочего IPv6 у компьютера нет: IPv6 в туннель не заводится, DNS не отдаёт AAAA (приложения используют IPv4)")
	}
	cfgPath, cfgKey, err := g.prepareConfig(ctx, s, srv, connect, activeRules)
	if err != nil {
		g.fail(err.Error())
		g.update(func(st *State) { st.Phase = PhaseError })
		return finish(endConfig)
	}
	g.curK.Store(srv.Key())

	g.logf("конфиг Xray подготовлен за %s (отпечаток %s, правил маршрутизации: %d)", time.Since(start).Round(100*time.Millisecond), cfgKey, g.activeRuleCount(activeRules))
	netBase := netSignature()

	lf := openAppend(filepath.Join(g.opt.DataDir, "logs", "xray.log"), 5<<20)
	cmd := exec.Command(exe, "run", "-c", cfgPath)
	g.prepCmd(cmd)
	{
		// вывод Xray идёт через фильтр: сайты и выходы — в журнал маршрутов, в xray.log — только нужный уровень
		var out io.Writer
		if lf != nil {
			out = lf
			defer lf.Close()
		}
		var journal *RouteJournal
		if s.RouteLog {
			journal = g.routes
		}
		flt := newXrayLogFilter(out, s.LogLevel, journal)
		cmd.Stdout = flt
		cmd.Stderr = flt
	}
	if err := cmd.Start(); err != nil {
		g.fail(fmt.Sprintf("не удалось запустить Xray: %v", err))
		return finish(endConfig)
	}
	attachToJob(cmd) // если служба упадёт, Xray и его TUN не останутся висеть
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	g.logf("запущен Xray (pid %d): %s → %s", cmd.Process.Pid, srv.String(), connect)
	g.update(func(st *State) {
		st.Running, st.Healthy, st.UDP = true, false, ""
		st.ExitIP, st.PingMS = "", 0
		st.Phase = PhaseConnecting
		st.Server, st.Address = srv.Remark, fmt.Sprintf("%s:%d", srv.Address, srv.Port)
		st.PID, st.Since, st.LastError = cmd.Process.Pid, time.Now(), ""
	})
	sctx, endSession := context.WithCancel(ctx)
	defer endSession()
	if !s.KillSwitch { // с Kill Switch прямые соединения службы блокируются, пинг до сервера измерить нельзя
		g.spawn(func() { g.pingLoop(sctx, net.JoinHostPort(connect, strconv.Itoa(srv.Port))) })
	}
	g.spawn(func() { g.trafficLoop(sctx) })
	stop := func() {
		_ = cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
	}

	// Пока туннель не поднялся, проверяем часто, чтобы быстро показать «включено».
	slowEvery := slowProbe
	graceUntil := time.Now().Add(startupGrace)
	probeT := time.NewTicker(fastProbe)
	defer probeT.Stop()
	netT := time.NewTicker(5 * time.Second)
	defer netT.Stop()
	udpT := time.NewTicker(90 * time.Second)
	defer udpT.Stop()

	lastTick := time.Now().Round(0) // Round(0) убирает монотонные часы: считаем по настенным, они идут и во сне
	fails := 0
	netPending := ""
	probing := false
	probeDone := make(chan bool, 1)

	runProbe := func() {
		if probing {
			return
		}
		probing = true
		g.spawn(func() { probeDone <- probeAny(ctx, s.ProbeURL) })
	}
	checkUDP := func() {
		g.spawn(func() {
			uctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			stunIP, ok := udpCheck(uctx)
			state := "fail"
			if ok {
				state = "ok"
			}
			// Внешний адрес определяем по HTTPS (TCP, как у приложений): STUN-сервер может идти напрямую по правилам
			// пользователя и тогда показал бы настоящий IP, а не адрес VPN-сервера.
			ip, _ := exitIPHTTP(ctx)
			viaHTTP := ip != nil
			if ip == nil {
				ip = stunIP
			}
			prev := g.Snapshot().UDP
			prevIP := g.Snapshot().ExitIP
			g.update(func(st *State) {
				st.UDP = state
				if ip != nil {
					st.ExitIP = ip.String()
				}
			})
			switch {
			case prev != state && ok:
				extra := ""
				if viaHTTP && stunIP != nil && !stunIP.Equal(ip) {
					extra = "; этот STUN-сервер идёт по правилам напрямую"
				}
				g.logf("UDP через туннель работает (STUN: внешний адрес %s%s)", stunIP, extra)
			case prev != state:
				g.logf("предупреждение: UDP через туннель не прошёл (STUN недоступен)")
			}
			if ip != nil && ip.String() != prevIP {
				g.logf("внешний IP через туннель: %s", ip)
			}
		})
	}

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

		case <-g.restart:
			g.logf("правила или подписка изменились — перезапуск туннеля")
			stop()
			return finish(endRefresh)

		case <-g.wake:
			s2 := g.loadSettings()
			if !s2.Enabled {
				stop()
				return finish(endDisable)
			}
			servers := g.loadServers(ctx, s2, fetchCacheOnly)
			if s2.PreferredServer != s.PreferredServer {
				g.idx = 0 // пользователь выбрал сервер сам: начинаем с него
			}
			if len(servers) == 0 {
				continue
			}
			if strings.TrimSpace(s2.PreferredServer) == "" {
				servers = g.autoOrder(ctx, servers)
			}
			want := Pick(servers, s2.PreferredServer, g.idx)
			if want.Key() != srv.Key() || g.configKey(s2, want) != g.configKey(s, srv) {
				g.logf("настройки изменены — перезапуск с новыми настройками")
				stop()
				return finish(endRefresh)
			}
			if s2.SubscriptionURL != s.SubscriptionURL || s2.RulesURL != s.RulesURL {
				signal(g.kick)
			}
			s = s2

		case <-probeT.C:
			now := time.Now().Round(0)
			gap := now.Sub(lastTick)
			lastTick = now
			if gap > 3*slowEvery {
				g.logf("обнаружен выход из сна (пауза %s) — перезапуск туннеля", gap.Round(time.Second))
				stop()
				return finish(endResume)
			}
			runProbe()

		case ok := <-probeDone:
			probing = false
			if ok {
				if !res.healthy {
					g.logf("туннель работает")
					g.failStreak, g.probeStreak = 0, 0
					probeT.Reset(slowEvery)
					checkUDP()
				}
				if fails > 0 {
					probeT.Reset(slowEvery)
				}
				res.healthy, fails = true, 0
				g.update(func(st *State) { st.Healthy, st.Phase, st.LastError, st.Attempts = true, PhaseOn, "", 0 })
				continue
			}
			if time.Now().Before(graceUntil) && !res.healthy {
				continue // идёт подъём туннеля: не считаем неудачи
			}
			fails++
			limit := 3
			if !res.healthy {
				limit = 4
			}
			g.logf("проверка туннеля не прошла (%d из %d)", fails, limit)
			g.update(func(st *State) { st.Healthy, st.Phase = false, PhaseConnecting })
			probeT.Reset(retryProbe)
			if fails >= limit {
				stop()
				return finish(endProbe)
			}

		case <-udpT.C:
			if res.healthy {
				checkUDP()
			}

		case <-netT.C:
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
		}
	}
}

func (g *Guard) activeRuleCount(c *rules.Compiled) int {
	if c == nil {
		return 0
	}
	return len(c.Rules)
}

// configKey — отпечаток конфига Xray для сервера: меняется, когда нужно перезапускать.
func (g *Guard) configKey(s settings.Settings, srv sub.Server) string {
	data, err := xcfg.Build(ParamsFrom(s, srv, "", g.rules.Active()))
	if err != nil {
		return "err:" + err.Error()
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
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

// ---------- базы geoip/geosite ----------

// assetDir — каталог баз для Xray: обновлённые (если целы) или встроенные в установщик.
func (g *Guard) assetDir() string { return geo.AssetDir(g.opt.DataDir, g.opt.InstallDir) }

func (g *Guard) reloadGeo() {
	g.geoMu.Lock()
	g.geo = nil
	g.geoMu.Unlock()
	// отпечаток баз входит в ключ проверенных конфигов, поэтому после обновления баз конфиги проверяются заново сами
}

// testStamp — отпечаток окружения проверки: размер и время файла xray и баз geo. Если Xray или базы сменились,
// сохранённые результаты проверок недействительны.
func (g *Guard) testStamp() string {
	var parts []string
	for _, p := range []string{filepath.Join(g.opt.InstallDir, xrayName()), filepath.Join(g.assetDir(), "geoip.dat"), filepath.Join(g.assetDir(), "geosite.dat")} {
		if fi, err := os.Stat(p); err == nil {
			parts = append(parts, fmt.Sprintf("%d@%d", fi.Size(), fi.ModTime().Unix()))
		} else {
			parts = append(parts, "-")
		}
	}
	return strings.Join(parts, "|")
}

func (g *Guard) testedPath() string { return filepath.Join(g.opt.DataDir, "tested.json") }

// loadTested поднимает с диска список проверенных конфигов (переживает перезагрузку: после неё проверка
// большого конфига, занимающая 5–30 секунд, не повторяется).
func (g *Guard) loadTested() {
	b, err := os.ReadFile(g.testedPath())
	if err != nil {
		return
	}
	var list []string
	if json.Unmarshal(b, &list) != nil {
		return
	}
	g.testedMu.Lock()
	defer g.testedMu.Unlock()
	g.tested = map[string]bool{}
	for _, k := range list {
		g.tested[k] = true
	}
}

func (g *Guard) configTested(key string) bool {
	k := key + "|" + g.testStamp()
	g.testedMu.Lock()
	defer g.testedMu.Unlock()
	return g.tested[k]
}

func (g *Guard) markTested(key string) {
	k := key + "|" + g.testStamp()
	g.testedMu.Lock()
	if g.tested == nil || len(g.tested) > 32 {
		g.tested = map[string]bool{}
	}
	g.tested[k] = true
	list := make([]string, 0, len(g.tested))
	for key := range g.tested {
		list = append(list, key)
	}
	g.testedMu.Unlock()
	if b, err := json.Marshal(list); err == nil {
		_ = settings.WriteFileAtomic(g.testedPath(), b, 0o600)
	}
}

// pingLoop раз в 10 секунд измеряет пинг до VPN-сервера, пока жива сессия.
func (g *Guard) pingLoop(ctx context.Context, addr string) {
	wait := 2 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 10 * time.Second
		rtt, ok := pingServer(ctx, addr)
		if ctx.Err() != nil {
			return
		}
		ms := -1
		if ok {
			ms = int(rtt.Milliseconds())
			if ms < 1 {
				ms = 1
			}
		}
		g.update(func(st *State) { st.PingMS = ms })
	}
}

// routeFlushLoop сохраняет журнал маршрутов на диск (не чаще раза в минуту) и при остановке службы.
func (g *Guard) routeFlushLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			g.routes.Flush(true)
			return
		case <-t.C:
			g.routes.Flush(false)
		}
	}
}
