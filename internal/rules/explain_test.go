package rules

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pbBytes(tag byte, b []byte) []byte {
	out := []byte{tag}
	l := len(b)
	for l >= 0x80 {
		out = append(out, byte(l)|0x80)
		l >>= 7
	}
	out = append(out, byte(l))
	return append(out, b...)
}

// fakeGeoIPFile строит geoip.dat с одной страной и одной сетью.
func fakeGeoIPFile(t *testing.T, country string, p netip.Prefix) string {
	t.Helper()
	cidr := append(pbBytes(0x0a, p.Addr().AsSlice()), 0x10, byte(p.Bits()))
	msg := append(pbBytes(0x0a, []byte(country)), pbBytes(0x12, cidr)...)
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, pbBytes(0x0a, msg), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const explainConf = `[General]
ipv6 = true
skip-proxy = 192.168.0.0/16, *.local
[Rule]
DOMAIN-SUFFIX,yandex.ru,DIRECT
DOMAIN-SUFFIX,apple.com,DIRECT
DOMAIN-SUFFIX,facetime.apple.com,PROXY
DOMAIN-KEYWORD,tiktok,PROXY
IP-CIDR,5.255.0.0/16,DIRECT,no-resolve
DOMAIN-SUFFIX,ads.example,REJECT
GEOIP,RU,DIRECT
FINAL,PROXY
`

func buildExplain(t *testing.T) *Compiled {
	t.Helper()
	c, err := Build(context.Background(), explainConf, nil, Options{IPv6Block: true, BlockQUIC: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func explain(t *testing.T, c *Compiled, input string, geo GeoLookup, ips ...string) Explanation {
	t.Helper()
	tg, err := ParseTarget(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ips {
		tg.IPs = append(tg.IPs, netip.MustParseAddr(s))
	}
	return c.Explain(tg, geo)
}

func TestExplainDomainsAndIPs(t *testing.T) {
	c := buildExplain(t)
	geo := LoadGeoIP(fakeGeoIPFile(t, "RU", netip.MustParsePrefix("77.88.0.0/18")))

	cases := []struct {
		input string
		ips   []string
		out   string
		line  int
	}{
		{"yandex.ru", []string{"77.88.55.88"}, "direct", 5},
		{"https://www.yandex.ru/search?q=1", []string{"77.88.55.88"}, "direct", 5},
		{"apple.com", []string{"17.253.144.10"}, "direct", 6},
		// строка DOMAIN-SUFFIX,apple.com,DIRECT стоит выше facetime и срабатывает первой
		{"facetime.apple.com", []string{"17.253.144.10"}, "direct", 6},
		{"www.tiktok-cdn.example", []string{"1.2.3.4"}, "proxy", 8},
		{"ads.example", []string{"1.2.3.4"}, "block", 10},
		{"whoer.net", []string{"104.26.1.1"}, "proxy", 12},
		{"77.88.8.8", nil, "direct", 11}, // GEOIP,RU
		{"5.255.1.1", nil, "direct", 9},  // IP-CIDR
		{"8.8.8.8", nil, "proxy", 12},    // FINAL
	}
	for _, tc := range cases {
		ex := explain(t, c, tc.input, geo, tc.ips...)
		r := ex.Results[0]
		if r.Xray.Outbound != tc.out {
			t.Errorf("%s: Xray → %s, ожидалось %s\n%s", tc.input, r.Xray.Outbound, tc.out, ex.Text())
		}
		if !r.Agree {
			t.Errorf("%s: правила Xray и строки конфига расходятся\n%s", tc.input, ex.Text())
		}
		if r.Config == nil || r.Config.Line != tc.line {
			t.Errorf("%s: строка конфига %+v, ожидалась %d", tc.input, r.Config, tc.line)
		}
	}
	// частный адрес объясняется служебным правилом, а не строкой конфига
	ex := explain(t, c, "192.168.1.5", geo)
	if ex.Results[0].Xray.Outbound != "direct" || ex.Results[0].Xray.Service == "" || ex.Results[0].Config != nil {
		t.Errorf("частный адрес: %+v", ex.Results[0])
	}
}

func TestExplainIPv6AndDNS(t *testing.T) {
	c := buildExplain(t)
	if !c.IPv6Block || !c.DNSHijack {
		t.Fatalf("ipv6 = true в конфиге не должен снимать блокировку: block=%v hijack=%v", c.IPv6Block, c.DNSHijack)
	}
	// IPv4 проверяется первым, IPv6-адрес блокируется служебным правилом
	ex := explain(t, c, "yandex.ru", nil, "2a02:6b8::2:242", "77.88.55.88")
	if ex.Results[0].IP != "77.88.55.88" || ex.Results[0].Xray.Outbound != "direct" {
		t.Errorf("первым должен идти IPv4: %+v", ex.Results[0])
	}
	if v6 := ex.Results[1]; v6.Xray.Outbound != "block" {
		t.Errorf("IPv6-адрес должен блокироваться: %+v\n%s", v6, ex.Text())
	}
	if !strings.Contains(ex.Text(), "IPv6 заблокирован") {
		t.Errorf("в тексте нет пометки про IPv6:\n%s", ex.Text())
	}
}

func TestParseTarget(t *testing.T) {
	ok := map[string][3]any{
		"yandex.ru":                    {"yandex.ru", 443, false},
		"YANDEX.RU.":                   {"yandex.ru", 443, false},
		"http://vk.com/feed":           {"vk.com", 80, false},
		"https://user@apple.com:8443/": {"apple.com", 8443, false},
		"example.org:8080":             {"example.org", 8080, false},
		"1.2.3.4":                      {"", 443, true},
		"[2001:db8::1]:8443":           {"", 8443, true},
		"2001:db8::1":                  {"", 443, true},
	}
	for in, w := range ok {
		got, err := ParseTarget(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got.Domain != w[0].(string) || got.Port != w[1].(int) || (len(got.IPs) > 0) != w[2].(bool) {
			t.Errorf("%q → %+v", in, got)
		}
	}
	for _, in := range []string{"", "   ", "просто слово", "a b.c"} {
		if _, err := ParseTarget(in); err == nil {
			t.Errorf("%q должно быть отклонено", in)
		}
	}
}

func TestIPv6ConfigNoteAndOverride(t *testing.T) {
	c := buildExplain(t)
	found := false
	for _, n := range c.Report.Notes {
		if strings.Contains(n, "перекрыт настройкой") {
			found = true
		}
	}
	if !found {
		t.Errorf("в отчёте должна быть заметка о том, что ipv6 = true перекрыт: %v", c.Report.Notes)
	}
	// если настройка выключена, действует конфиг
	c2, err := Build(context.Background(), explainConf, nil, Options{IPv6Block: false})
	if err != nil {
		t.Fatal(err)
	}
	if c2.IPv6Block {
		t.Error("при выключенной настройке и ipv6 = true блокировки быть не должно")
	}
}
