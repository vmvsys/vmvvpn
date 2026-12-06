package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"time"

	"vmvvpn/internal/geo"
	"vmvvpn/internal/netfetch"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
)

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

// subCache — кэш подписки привязан к ссылке: смена ссылки не подхватывает серверы старой.
func (g *Guard) subCache(url string) string {
	return filepath.Join(g.opt.DataDir, "subscription-"+shortHash(url)+".cache")
}

type fetchMode int

const (
	fetchCacheOnly fetchMode = iota // только кэш
	fetchIfStale                    // сеть, если кэш старше интервала
	fetchForce                      // сеть всегда
)

// loadServers возвращает список серверов. Если подписка недоступна, работает по кэшу.
func (g *Guard) loadServers(ctx context.Context, s settings.Settings, mode fetchMode) []sub.Server {
	if s.SubscriptionURL == "" {
		servers := parseLinks(s.Links)
		g.setServers(servers)
		return servers
	}
	cache := g.subCache(s.SubscriptionURL)
	fi, statErr := os.Stat(cache)
	stale := statErr != nil || time.Since(fi.ModTime()) > time.Duration(s.RefreshMinutes)*time.Minute
	if mode == fetchForce || (mode == fetchIfStale && stale) {
		servers, err := g.fetchAndCache(ctx, s, cache)
		if err == nil {
			g.setServers(servers)
			return servers
		}
		msg := netfetch.MaskText(err.Error(), s.SubscriptionURL)
		g.logf("обновление подписки (%s) не удалось: %s", sub.MaskURL(s.SubscriptionURL), msg)
		g.update(func(st *State) { st.SubError = "подписка не обновилась: " + msg })
	}
	if body, err := os.ReadFile(cache); err == nil {
		if res, err := sub.Decode(body); err == nil {
			g.setServers(res.Servers)
			if statErr == nil {
				g.update(func(st *State) {
					if st.LastRefresh.IsZero() {
						st.LastRefresh = fi.ModTime()
					}
				})
			}
			return res.Servers
		}
	}
	servers := parseLinks(s.Links)
	g.setServers(servers)
	return servers
}

func (g *Guard) setServers(servers []sub.Server) {
	g.srvList.Store(append([]sub.Server(nil), servers...))
	names := make([]string, 0, len(servers))
	profiles := make([]ProfileStatus, 0, len(servers))
	for _, s := range servers {
		n := s.Remark
		if n == "" {
			n = s.Address
		}
		names = append(names, n)
		mark := sub.Classify(s)
		profiles = append(profiles, ProfileStatus{Name: n, Level: mark.Level, Codes: mark.Codes})
	}
	g.update(func(st *State) { st.Servers, st.Names, st.Profiles = len(servers), names, profiles })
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
		g.logf("подписка: пропущено — %s", sk)
	}
	if err := settings.WriteFileAtomic(cache, body, 0o600); err != nil {
		g.logf("не удалось сохранить кэш подписки: %v", err)
	}
	g.logf("подписка обновлена: серверов %d", len(res.Servers))
	g.update(func(st *State) { st.LastRefresh = time.Now(); st.SubError = "" })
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

// ---------- общее обновление: подписка + правила ----------

// RefreshResult — итог обновления для окна.
type RefreshResult struct {
	Servers      int    `json:"servers"`
	SubOK        bool   `json:"sub_ok"`
	SubError     string `json:"sub_error,omitempty"`
	RulesSet     bool   `json:"rules_set"`
	RulesOK      bool   `json:"rules_ok"`
	RulesError   string `json:"rules_error,omitempty"`
	RulesChanged bool   `json:"rules_changed"`
	RulesSummary string `json:"rules_summary,omitempty"`
	GeoOK        bool   `json:"geo_ok"`
	GeoChanged   bool   `json:"geo_changed"`
	GeoError     string `json:"geo_error,omitempty"`
}

type refresher struct {
	mu           sync.Mutex // одно обновление за раз
	lastSub      time.Time
	lastSubURL   string
	lastRules    time.Time
	lastRulesURL string
}

// refreshAll обновляет подписку и/или правила. При force обновляет всё безусловно.
// Если что-то изменилось и Xray уже работает, просит надзирателя перезапустить сессию.
func (g *Guard) refreshAll(ctx context.Context, s settings.Settings, doSub, doRules, force bool) RefreshResult {
	g.ref.mu.Lock()
	defer g.ref.mu.Unlock()
	var res RefreshResult
	mode := fetchIfStale
	if force {
		mode = fetchForce
	}

	if doSub {
		g.ref.lastSub, g.ref.lastSubURL = time.Now(), s.SubscriptionURL
		before := g.Snapshot().LastRefresh
		servers := g.loadServers(ctx, s, mode)
		res.Servers = len(servers)
		st := g.Snapshot()
		res.SubOK = s.SubscriptionURL == "" || st.SubError == "" || st.LastRefresh.After(before)
		if s.SubscriptionURL != "" && st.SubError != "" && !st.LastRefresh.After(before) {
			res.SubOK = false
			res.SubError = st.SubError
		}
		if cur := g.curKey(); cur != "" && len(servers) > 0 {
			found := false
			for _, sv := range servers {
				if sv.Key() == cur {
					found = true
					break
				}
			}
			if !found {
				g.logf("выбранный сервер изменился в подписке — перезапуск")
				g.requestRestart()
			}
		}
	}
	if doRules {
		g.ref.lastRules, g.ref.lastRulesURL = time.Now(), s.RulesURL
		res.RulesSet = s.RulesURL != ""
		changed, err := g.rules.Refresh(ctx, s.RulesURL)
		res.RulesChanged = changed
		res.RulesOK = err == nil
		if err != nil {
			res.RulesError = err.Error()
		}
		res.RulesSummary = g.rules.Status().Summary
		if changed {
			g.requestRestart()
		}
	}
	g.update(func(*State) {})
	return res
}

// refreshLoop — фоновое автообновление по таймеру и при смене ссылок.
func (g *Guard) refreshLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-g.kick:
		}
		s := g.loadSettings()
		g.ref.mu.Lock()
		subDue := s.SubscriptionURL != "" && (s.SubscriptionURL != g.ref.lastSubURL || time.Since(g.ref.lastSub) >= time.Duration(s.RefreshMinutes)*time.Minute)
		rulesDue := s.RulesURL != g.ref.lastRulesURL || (s.RulesURL != "" && time.Since(g.ref.lastRules) >= time.Duration(s.RulesRefreshMinutes)*time.Minute)
		// после неудачи повторяем не чаще, чем раз в 2 минуты
		if subDue && s.SubscriptionURL == g.ref.lastSubURL && time.Since(g.ref.lastSub) < 2*time.Minute && g.Snapshot().SubError != "" {
			subDue = false
		}
		if rulesDue && s.RulesURL == g.ref.lastRulesURL && time.Since(g.ref.lastRules) < 2*time.Minute && g.rules.Status().LastError != "" {
			rulesDue = false
		}
		urlChanged := s.SubscriptionURL != g.ref.lastSubURL
		g.ref.mu.Unlock()
		if !subDue && !rulesDue {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		g.refreshAll(rctx, s, subDue, rulesDue, subDue && urlChanged)
		cancel()
	}
}

// ---------- обновление баз geoip/geosite ----------

// updateGeo скачивает базы, если пора (или force). Если файлы сменились и Xray работает — перезапускает его,
// чтобы новые базы применились без участия пользователя.
func (g *Guard) updateGeo(ctx context.Context, force bool) (changed bool, err error) {
	if !force && !geo.Due(g.opt.DataDir, time.Now()) {
		return false, nil
	}
	changed, err = geo.Update(ctx, g.opt.DataDir, g.logf)
	m := geo.LoadMeta(g.opt.DataDir)
	g.update(func(st *State) { st.GeoUpdated, st.GeoChecked, st.GeoError = m.Updated, m.Checked, m.Error })
	if err != nil {
		g.logf("базы geo не обновились: %v", err)
		return false, err
	}
	if changed {
		g.reloadGeo()
		if g.Snapshot().Running {
			g.logf("базы geo обновлены — перезапуск туннеля для применения")
			g.requestRestart()
		}
	}
	return changed, nil
}

// geoLoop проверяет базы вскоре после старта и далее по таймеру (раз в сутки, после сбоя — раз в час).
func (g *Guard) geoLoop(ctx context.Context) {
	m := geo.LoadMeta(g.opt.DataDir)
	g.update(func(st *State) { st.GeoUpdated, st.GeoChecked, st.GeoError = m.Updated, m.Checked, m.Error })
	first := time.NewTimer(geoStartDelay)
	defer first.Stop()
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-first.C:
		case <-t.C:
		}
		uctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		_, _ = g.updateGeo(uctx, false)
		cancel()
	}
}
