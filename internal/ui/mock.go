package ui

import (
	"context"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"vmvvpn/internal/guard"
	"vmvvpn/internal/rules"
	"vmvvpn/internal/settings"
)

// Mock — заглушка службы для проверки вёрстки в браузере без Windows и без VPN.
// Сценарий выбирается параметром ?state=on|off|connecting|retry|error|unconfigured|udpfail|offline.
type Mock struct {
	mu       sync.Mutex
	scenario string
	set      settings.Settings
	Offline  bool
}

// NewMock создаёт заглушку со сценарием «off».
func NewMock() *Mock {
	s := settings.Default()
	s.SubscriptionURL = "https://panel.example.com/sub/token"
	s.RulesURL = "https://example.com/proxy.conf"
	m := &Mock{scenario: "off", set: s}
	return m
}

// SetScenario переключает сценарий.
func (m *Mock) SetScenario(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scenario = name
	m.Offline = name == "offline"
	if name == "unconfigured" {
		m.set.SubscriptionURL, m.set.RulesURL = "", ""
	} else if m.set.SubscriptionURL == "" {
		m.set.SubscriptionURL = "https://panel.example.com/sub/token"
		m.set.RulesURL = "https://example.com/proxy.conf"
	}
}

// Watch подключает переключение сценария к параметру ?state= любого запроса.
func (m *Mock) Watch(r *http.Request) {
	if s := r.URL.Query().Get("state"); s != "" {
		m.SetScenario(s)
	}
}

func (m *Mock) Snapshot() guard.State {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	st := guard.State{
		Version: "2011261822", Enabled: false, Phase: guard.PhaseOff, SubURLSet: m.set.SubscriptionURL != "",
		Servers: 4, Names: []string{"Нидерланды · NL-1", "Германия · DE-1", "Финляндия · FI-1", "США · US-1"},
		LastRefresh: now.Add(-37 * time.Minute), PreferredSrv: m.set.PreferredServer, UDP: "ok", Mode: m.set.Mode,
	}
	st.Rules = rules.Status{
		URLSet: m.set.RulesURL != "", Active: m.set.RulesURL != "", LastOK: now.Add(-12 * time.Minute),
		Summary: "применено 201341, пропущено 23", Applied: 201341, Skipped: 23,
		Issues: []rules.Issue{
			{Kind: rules.IssueSkipped, Line: 1293, Text: `^https?://www\.google-analytics\.com - reject`, Reason: "раздел [URL Rewrite] не поддерживается"},
			{Kind: rules.IssueSkipped, Line: 58, Text: "bypass-system = true", Reason: "системные вызовы iOS; на Windows неприменимо"},
			{Kind: rules.IssueSkipped, Line: 85, Text: "always-real-ip = *.fbcdn.net, …", Reason: "fake-IP DNS не используется"},
			{Kind: rules.IssueSkipped, Source: "https://raw.githubusercontent.com/…", Line: 44, Text: "USER-AGENT,TikTok*", Reason: "USER-AGENT работает только с расшифровкой HTTPS (MITM), в Xray невозможно"},
		},
	}
	switch m.scenario {
	case "on", "udpfail":
		st.Enabled, st.Phase, st.Running, st.Healthy = true, guard.PhaseOn, true, true
		st.Server, st.Since = "Нидерланды · NL-1", now.Add(-2*time.Hour)
		st.ExitIP, st.PingMS = "203.0.113.7", 48 // адрес из диапазона документации
		st.StatsOK, st.RxBytes, st.TxBytes, st.RxSpeed, st.TxSpeed = true, 1_340_000_000, 212_000_000, 2_400_000, 180_000
		if m.scenario == "udpfail" {
			st.UDP = "fail"
		}
	case "connecting":
		st.Enabled, st.Phase, st.Running = true, guard.PhaseConnecting, true
		st.Server = "Нидерланды · NL-1"
	case "retry":
		st.Enabled, st.Phase, st.Attempts = true, guard.PhaseConnecting, 2
		st.Server = "Германия · DE-1"
	case "error":
		st.Enabled, st.Phase = true, guard.PhaseError
		st.LastError = "не найден xray.exe рядом с программой"
	case "unconfigured":
		st.SubURLSet, st.Servers, st.Names = false, 0, nil
		st.Rules = rules.Status{}
		st.LastRefresh = time.Time{}
	}
	return st
}

func (m *Mock) Settings() settings.Settings { m.mu.Lock(); defer m.mu.Unlock(); return m.set }
func (m *Mock) SaveSettings(s settings.Settings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.Normalize()
	m.set = s
	return nil
}
func (m *Mock) SetEnabled(on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if on {
		m.scenario = "connecting"
	} else {
		m.scenario = "off"
	}
	return nil
}
func (m *Mock) RefreshNow(ctx context.Context) guard.RefreshResult {
	return guard.RefreshResult{Servers: 4, SubOK: true, RulesSet: true, RulesOK: true, RulesSummary: "применено 201341, пропущено 23"}
}
func (m *Mock) LogTail(name string, n int) []string {
	if name == "xray" {
		return []string{"2026/11/20 14:01:05 [Warning] core: Xray 26.11.9 started", "2026/11/20 14:12:31 [Warning] app/proxyman/outbound: failed to process outbound traffic > proxy/freedom: failed to open connection to tcp:203.0.113.55:443 > dial tcp: i/o timeout"}
	}
	return []string{
		"2026/11/20 14:01:02 VMVVPN 2011261822 запущен",
		"2026/11/20 14:01:03 правила: загружены из кэша (применено 201341, пропущено 23)",
		"2026/11/20 14:01:05 запущен Xray (pid 4120): Нидерланды · NL-1 — 203.0.113.10:443 [xhttp/reality] → 203.0.113.10",
		"2026/11/20 14:01:09 туннель работает",
		"2026/11/20 14:01:10 UDP через туннель работает (STUN: внешний адрес 203.0.113.10)",
		"2026/11/20 14:38:00 подписка обновлена: серверов 4",
	}
}

const mockRulesConf = `[General]
ipv6 = true
[Rule]
DOMAIN-SUFFIX,vpn.example.org,PROXY
DOMAIN-SUFFIX,apple.com,DIRECT
DOMAIN-SUFFIX,yandex.ru,DIRECT
DOMAIN-SUFFIX,vk.com,DIRECT
DOMAIN-SUFFIX,ads.example,REJECT
FINAL,PROXY
`

// ExplainTarget в макете работает по небольшому набору правил (демонстрация окна проверки).
func (m *Mock) ExplainTarget(ctx context.Context, input string) (rules.Explanation, error) {
	t, err := rules.ParseTarget(input)
	if err != nil {
		return rules.Explanation{}, err
	}
	c, err := rules.Build(ctx, mockRulesConf, nil, rules.Options{IPv6Block: true, BlockQUIC: true})
	if err != nil {
		return rules.Explanation{}, err
	}
	if t.Domain != "" {
		t.IPs = []netip.Addr{netip.MustParseAddr("203.0.113.20")}
	}
	return c.Explain(t, nil), nil
}

func (m *Mock) RouteJournal(limit int) []guard.RouteEntry {
	now := time.Now()
	return []guard.RouteEntry{
		{Host: "www.yandex.ru", Outbound: "direct", Net: "tcp", Port: 443, Count: 42, Last: now.Add(-20 * time.Second)},
		{Host: "vpn.example.org", Outbound: "proxy", Net: "tcp", Port: 443, Count: 7, Last: now.Add(-1 * time.Minute)},
		{Host: "whoer.net", Outbound: "proxy", Net: "tcp", Port: 443, Count: 3, Last: now.Add(-4 * time.Minute)},
		{Host: "ads.example", Outbound: "block", Net: "tcp", Port: 443, Count: 15, Last: now.Add(-9 * time.Minute)},
		{Host: "77.88.55.88", Outbound: "direct", Net: "udp", Port: 443, Count: 2, Last: now.Add(-30 * time.Minute)},
	}
}
func (m *Mock) ClearRouteJournal() {}
func (m *Mock) PingServers(ctx context.Context) map[string]int {
	return map[string]int{"Нидерланды · NL-1": 48, "Германия · DE-1": 63, "Финляндия · FI-1": 97, "США · US-1": -1}
}

// IsOffline сообщает, что сценарий имитирует отсутствие службы.
func (m *Mock) IsOffline() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.Offline }
