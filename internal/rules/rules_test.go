package rules

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vmvvpn/internal/netfetch"
)

func readTD(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// stubFetcher отдаёт файлы из testdata по имени файла в ссылке, остальным — заглушку.
func stubFetcher() Fetcher {
	return FetcherFunc(func(ctx context.Context, url string) ([]byte, bool, error) {
		base := strings.ToLower(url[strings.LastIndex(url, "/")+1:])
		entries, _ := os.ReadDir("testdata")
		for _, e := range entries {
			if strings.ToLower(e.Name()) == base {
				b, err := os.ReadFile(filepath.Join("testdata", e.Name()))
				return b, false, err
			}
		}
		return []byte("DOMAIN-SUFFIX,stub-" + strings.ReplaceAll(base, ".", "-") + ".test\n"), false, nil
	})
}

func compileFile(t *testing.T, name string, opt Options) (*Config, *Compiled) {
	t.Helper()
	cfg := Parse(readTD(t, name))
	sets, err := LoadSets(context.Background(), cfg, stubFetcher(), netfetch.MaskURL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Compile(cfg, sets, opt)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, c
}

func TestParseMishaBasic(t *testing.T) {
	cfg := Parse(readTD(t, "misha_ru_basic.conf"))
	if !cfg.Recognized {
		t.Fatal("разделы не распознаны")
	}
	if got := cfg.General["ipv6"].Value; got != "false" {
		t.Errorf("ipv6 = %q", got)
	}
	if cfg.General["hijack-dns"].Value != ":53" {
		t.Errorf("hijack-dns = %q", cfg.General["hijack-dns"].Value)
	}
	// группы лежат прямо в [General] (заголовок [Proxy Group] закомментирован)
	for _, name := range []string{"israel-group", "auto"} {
		g := cfg.Groups[name]
		if g == nil || g.Type != "url-test" || !g.InGeneral {
			t.Errorf("группа %s разобрана неверно: %+v", name, g)
		}
	}
	if len(cfg.Rules) != 8 {
		t.Fatalf("правил %d, ожидалось 8", len(cfg.Rules))
	}
	last := cfg.Rules[len(cfg.Rules)-1]
	if last.Type != "FINAL" || last.Policy != "DIRECT" {
		t.Errorf("последнее правило: %+v", last)
	}
	if !cfg.Rules[1].NoResolve {
		t.Error("no-resolve у второго RULE-SET не распознан")
	}
	if got := len(cfg.SetRefs()); got != 7 {
		t.Errorf("списков %d, ожидалось 7", got)
	}
}

func TestCompileMishaBasicOrderAndFinal(t *testing.T) {
	_, c := compileFile(t, "misha_ru_basic.conf", Options{IPv6Block: true, BlockQUIC: true})
	if c.Final != TagDirect {
		t.Errorf("final = %s", c.Final)
	}
	last := c.Rules[len(c.Rules)-1]
	if last["outboundTag"] != "direct" || last["network"] != "tcp,udp" {
		t.Errorf("последнее правило Xray: %v", last)
	}
	// порядок: перехват DNS → private → DNS-модуль → ... → пользовательские → финал
	if c.Rules[0]["outboundTag"] != TagDNSOut {
		t.Errorf("первое правило должно перехватывать DNS: %v", c.Rules[0])
	}
	if !c.DNSHijack || c.DNS == nil {
		t.Error("ожидался перехват DNS (hijack-dns)")
	}
	if c.Report.Applied == 0 {
		t.Error("ничего не применено")
	}
	t.Log(c.Report.Text(false))
	// IP-ASN из Telegram.list должен быть пропущен с номером строки
	foundASN := false
	for _, i := range c.Report.Issues {
		if strings.Contains(i.Reason, "IP-ASN") && i.Line > 0 && i.Source != "" {
			foundASN = true
		}
	}
	if !foundASN {
		t.Error("IP-ASN не попал в отчёт")
	}
}

func TestPolicyCaseAndMerging(t *testing.T) {
	_, c := compileFile(t, "h2y_banlist_excerpt.conf", Options{})
	// сотни подряд идущих DOMAIN-SUFFIX с одной политикой склеиваются в одно правило Xray
	if len(c.Rules) > 30 {
		t.Errorf("правил Xray слишком много (%d): слияние не работает", len(c.Rules))
	}
	hasBlock, hasProxy := false, false
	for _, r := range c.Rules {
		switch r["outboundTag"] {
		case "block":
			hasBlock = true
		case "proxy":
			hasProxy = true
		}
	}
	if !hasBlock || !hasProxy {
		t.Errorf("ожидались правила block и proxy (Reject/Proxy в смешанном регистре): block=%v proxy=%v", hasBlock, hasProxy)
	}
}

func TestLogicalRules(t *testing.T) {
	text := `[Rule]
AND,((DOMAIN,www.example.com),(DST-PORT,443)),DIRECT
OR,((DST-PORT,80),(DST-PORT,8080)),PROXY
AND,((PROTOCOL,UDP),(DST-PORT,443)),REJECT
OR,((AND,((DOMAIN-SUFFIX,a.com),(PROTOCOL,TCP))),(DOMAIN-SUFFIX,b.com)),PROXY
NOT,((DST-PORT,80)),DIRECT
AND,((DOMAIN,x.com),(DOMAIN,y.com)),DIRECT
FINAL,PROXY
`
	cfg := Parse(text)
	c, err := Compile(cfg, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c.Rules)
	js := string(b)
	for _, want := range []string{`"domain":["full:www.example.com"]`, `"port":"443"`, `"network":"udp"`, `"domain":["domain:b.com"]`, `"network":"tcp"`} {
		if !strings.Contains(js, want) {
			t.Errorf("в правилах нет %s\n%s", want, js)
		}
	}
	skipped := map[int]string{}
	for _, i := range c.Report.Issues {
		if i.Kind == IssueSkipped {
			skipped[i.Line] = i.Reason
		}
	}
	if skipped[6] == "" || !strings.Contains(skipped[6], "NOT") {
		t.Errorf("NOT (строка 6) должен быть пропущен, пропуски: %v", skipped)
	}
	if skipped[7] == "" {
		t.Errorf("AND из двух доменов (строка 7) должен быть пропущен: %v", skipped)
	}
}

func TestUnsupportedSectionsAreSkippedWithLines(t *testing.T) {
	text := "[General]\nbypass-system = true\n[Rule]\nDOMAIN,a.com,PROXY\nUSER-AGENT,Foo*,REJECT\nFINAL,DIRECT\n[URL Rewrite]\n^https?://x.cn https://y.com 302\n[MITM]\nhostname = *.google.cn\n[Script]\nfoo = bar\n"
	c, err := Compile(Parse(text), nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Report.Skipped != 4 || c.Report.NotNeeded != 1 {
		t.Errorf("пропущено %d (ожидалось 4), не требуется %d (ожидалось 1: bypass-system)\n%s", c.Report.Skipped, c.Report.NotNeeded, c.Report.Text(true))
	}
	lines := map[int]bool{}
	for _, i := range c.Report.Issues {
		lines[i.Line] = true
	}
	for _, n := range []int{2, 5, 8, 10, 12} {
		if !lines[n] {
			t.Errorf("нет замечания для строки %d", n)
		}
	}
}

func TestGarbageIsRejected(t *testing.T) {
	for name, text := range map[string]string{
		"html":   "<html><body>Access denied</body></html>",
		"empty":  "",
		"norule": "[General]\nipv6 = false\n",
	} {
		if _, err := Compile(Parse(text), nil, Options{}); err == nil {
			t.Errorf("%s: ожидалась ошибка", name)
		}
	}
}

func TestHostAndDNS(t *testing.T) {
	text := `[General]
dns-server = https://dns.alidns.com/dns-query, tls://1.1.1.1:853, 223.5.5.5, system
skip-proxy = 192.168.0.0/16, *.local, localhost, captive.apple.com
tun-excluded-routes = 10.0.0.0/8
[Rule]
FINAL,PROXY
[Host]
example.com = 1.2.3.4
*.corp.example = 10.1.1.1
intra.example = server:223.5.5.5
`
	c, err := Compile(Parse(text), nil, Options{FallbackDNS: []string{"1.1.1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !c.DNSHijack {
		t.Error("ожидался перехват DNS")
	}
	b, _ := json.Marshal(c.DNS)
	js := string(b)
	for _, want := range []string{`"full:example.com":"1.2.3.4"`, `"domain:corp.example":"10.1.1.1"`, `https://dns.alidns.com/dns-query`, `"223.5.5.5"`, `"full:intra.example"`} {
		if !strings.Contains(js, want) {
			t.Errorf("в DNS нет %s\n%s", want, js)
		}
	}
	if strings.Contains(js, "tls://") {
		t.Error("DoT-сервер не должен попасть в конфиг Xray")
	}
	rb, _ := json.Marshal(c.Rules)
	for _, want := range []string{`domain:local`, `full:localhost`, `192.168.0.0/16`, `10.0.0.0/8`} {
		if !strings.Contains(string(rb), want) {
			t.Errorf("в правилах нет %s", want)
		}
	}
}

func TestGroupsResolveToPolicies(t *testing.T) {
	text := "[Proxy Group]\nMyAuto = url-test, a, b, interval=600\nLocal = select, DIRECT, PROXY\n[Rule]\nDOMAIN,a.com,MyAuto\nDOMAIN,b.com,Local\nDOMAIN,c.com,Unknown\nFINAL,PROXY\n"
	c, err := Compile(Parse(text), nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range c.Rules {
		if d, ok := r["domain"].([]string); ok {
			got[d[0]] = r["outboundTag"].(string)
		}
	}
	if got["full:a.com"] != "proxy" || got["full:b.com"] != "direct" || got["full:c.com"] != "proxy" {
		t.Errorf("политики: %v", got)
	}
	if c.Report.Approx != 3 {
		t.Errorf("приближённых %d, ожидалось 3\n%s", c.Report.Approx, c.Report.Text(true))
	}
}

func TestDeterministicHash(t *testing.T) {
	_, a := compileFile(t, "misha_ru_basic.conf", Options{})
	_, b := compileFile(t, "misha_ru_basic.conf", Options{})
	if a.Hash != b.Hash {
		t.Error("хэш правил нестабилен")
	}
	_, c := compileFile(t, "misha_ru_geo.conf", Options{})
	if a.Hash == c.Hash {
		t.Error("разные конфиги дали одинаковый хэш")
	}
}

func TestAllSamplesCompile(t *testing.T) {
	for _, f := range []string{"misha_ru_basic.conf", "misha_ru_mini.conf", "misha_ru_geo.conf", "lowertop_lazy.conf", "h2y_banlist_excerpt.conf"} {
		t.Run(f, func(t *testing.T) {
			_, c := compileFile(t, f, Options{})
			t.Log(c.Report.Summary(), "правил Xray:", len(c.Rules))
			if c.Report.Applied == 0 {
				t.Error("ничего не применено")
			}
		})
	}
}
