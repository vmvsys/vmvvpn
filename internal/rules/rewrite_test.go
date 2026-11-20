package rules

import (
	"net/netip"
	"strings"
	"testing"
)

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestRewriteHost(t *testing.T) {
	ok := map[string][3]any{
		`^https?://www\.google-analytics\.com`: {"www.google-analytics.com", false, true},
		`^https?://.*\.googlesyndication\.com`: {"googlesyndication.com", true, true},
		`^https?://[\w-]+\.googlevideo\.com`:   {"googlevideo.com", true, true},
		`^http://ads.example.org$`:             {"ads.example.org", false, true},
	}
	for in, w := range ok {
		h, wild, good := rewriteHost(in)
		if h != w[0] || wild != w[1] || good != w[2] {
			t.Errorf("%s → %q %v %v", in, h, wild, good)
		}
	}
	for _, in := range []string{
		`^https?://www\.youtube\.com/api/stats/ads`, // путь
		`^https?://www\.youtube\.com/ptracking`,
		`^https?://[\w-]+\.googlevideo\.com/videogoodput`,
		`^https?://s\.youtube\.com/`,    // даже корневой путь: слишком широко
		`^https?://(a|b)\.example\.com`, // альтернативы
		`example\.com`,                  // нет схемы
	} {
		if h, _, good := rewriteHost(in); good {
			t.Errorf("%s не должно превращаться в домен, получено %q", in, h)
		}
	}
}

const rewriteConf = `[General]
ipv6 = true
[Rule]
DOMAIN-SUFFIX,youtube.com,PROXY
FINAL,DIRECT
[URL Rewrite]
^https?://www\.google-analytics\.com - reject
^https?://.*\.googlesyndication\.com - reject
^https?://www\.youtube\.com/api/stats/ads - reject
^https?://x\.example/ https://y.example/ 302
`

func TestURLRewriteBlocksWholeDomainsOnly(t *testing.T) {
	cfg := Parse(rewriteConf)
	c, err := Compile(cfg, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// два адреса без пути стали блокировкой домена (приближённо), два остальных пропущены с номерами строк
	if c.Report.Approx != 2 || c.Report.Skipped != 2 {
		t.Fatalf("приближённо %d (ожидалось 2), пропущено %d (ожидалось 2)\n%s", c.Report.Approx, c.Report.Skipped, c.Report.Text(true))
	}
	lines := map[int]IssueKind{}
	for _, i := range c.Report.Issues {
		lines[i.Line] = i.Kind
	}
	if lines[7] != IssueApprox || lines[8] != IssueApprox || lines[9] != IssueSkipped || lines[10] != IssueSkipped {
		t.Errorf("замечания по строкам: %v", lines)
	}
	// блокировки стоят раньше обычных правил: rewrite в Shadowrocket срабатывает до маршрутизации
	ex := explainWith(t, c, "www.google-analytics.com", "142.250.1.1")
	if ex.Results[0].Xray.Outbound != "block" || ex.Results[0].Config == nil || ex.Results[0].Config.Line != 7 || !ex.Results[0].Agree {
		t.Errorf("google-analytics: %+v\n%s", ex.Results[0], ex.Text())
	}
	if ex := explainWith(t, c, "pagead2.googlesyndication.com", "142.250.1.2"); ex.Results[0].Xray.Outbound != "block" {
		t.Errorf("googlesyndication: %s", ex.Text())
	}
	// youtube.com целиком не блокируется
	if ex := explainWith(t, c, "www.youtube.com", "142.250.1.3"); ex.Results[0].Xray.Outbound != "proxy" {
		t.Errorf("youtube.com должен идти по правилам: %s", ex.Text())
	}
	if !strings.Contains(c.Report.Summary(), "приближённо 2") {
		t.Errorf("сводка: %s", c.Report.Summary())
	}
}

func TestNotNeededSettingsAreNotSkipped(t *testing.T) {
	text := "[General]\nalways-real-ip = *.example.com\nbypass-system = true\ndns-cache-ttl = 600\ntcp-fast-open = true\nudp = true\nupdate-url = https://example.org/x\nstun-response-ip = 1.2.3.4\n[Rule]\nFINAL,PROXY\n"
	c, err := Compile(Parse(text), nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Report.NotNeeded != 6 || c.Report.Skipped != 1 {
		t.Fatalf("не требуется %d (ожидалось 6), пропущено %d (ожидалось 1: stun-response-ip)\n%s", c.Report.NotNeeded, c.Report.Skipped, c.Report.Text(true))
	}
	if s := c.Report.Summary(); !strings.Contains(s, "не требуется 6") {
		t.Errorf("сводка: %s", s)
	}
}

func TestDirectDNSCollectsDomains(t *testing.T) {
	text := "[General]\ndns-direct-system = true\ndns-fallback-to-system = false\nskip-proxy = 192.168.0.0/16, *.local\n[Rule]\nDOMAIN-SUFFIX,bank.example,DIRECT\nDOMAIN,pay.example,DIRECT\nDOMAIN-KEYWORD,sber,DIRECT\nIP-CIDR,5.255.0.0/16,DIRECT\nDOMAIN-SUFFIX,vpn.example,PROXY\nFINAL,PROXY\n"
	c, err := Compile(Parse(text), nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !c.DirectDNS || !c.DNSHijack || c.DNS == nil {
		t.Fatalf("dns-direct-system должен включать DNS-модуль: directDNS=%v hijack=%v dns=%v", c.DirectDNS, c.DNSHijack, c.DNS)
	}
	got := strings.Join(c.DirectDomains, " ")
	for _, want := range []string{"domain:bank.example", "full:pay.example", "sber", "domain:local"} {
		if !strings.Contains(got, want) {
			t.Errorf("в прямых доменах нет %q: %s", want, got)
		}
	}
	if strings.Contains(got, "vpn.example") || strings.Contains(got, "5.255") {
		t.Errorf("в прямые домены попало лишнее: %s", got)
	}
	if c.Report.Skipped != 0 {
		t.Errorf("dns-direct-system и dns-fallback-to-system теперь поддерживаются:\n%s", c.Report.Text(true))
	}
	// без ключа ничего не меняется
	c2, _ := Compile(Parse("[Rule]\nDOMAIN-SUFFIX,bank.example,DIRECT\nFINAL,PROXY\n"), nil, Options{})
	if c2.DirectDNS || len(c2.DirectDomains) != 0 {
		t.Errorf("без dns-direct-system DNS провайдера использоваться не должен")
	}
}

func explainWith(t *testing.T, c *Compiled, host, ip string) Explanation {
	t.Helper()
	tg, err := ParseTarget(host)
	if err != nil {
		t.Fatal(err)
	}
	tg.IPs = append(tg.IPs, mustAddr(ip))
	return c.Explain(tg, nil)
}
