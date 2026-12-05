package xcfg

import (
	"encoding/json"
	"strings"
	"testing"
	"vmvvpn/internal/rules"

	"vmvvpn/internal/sub"
)

const id = "11111111-2222-3333-4444-555555555555"

func mustServer(t *testing.T, link string) sub.Server {
	t.Helper()
	s, err := sub.ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func build(t *testing.T, p Params) map[string]any {
	t.Helper()
	data, err := Build(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("невалидный JSON: %v\n%s", err, data)
	}
	return m
}

func base(t *testing.T) Params {
	return Params{
		Server:   mustServer(t, "vless://"+id+"@host.example:443?type=xhttp&security=reality&pbk=PUB&sni=front.example&sid=ab&path=%2Fx&mode=auto&fp=chrome#srv"),
		TunDNS:   []string{"1.1.1.1", "8.8.8.8"},
		LogLevel: "warning",
	}
}

func inbound(m map[string]any) map[string]any {
	return m["inbounds"].([]any)[0].(map[string]any)
}

func outbound(m map[string]any, tag string) map[string]any {
	for _, o := range m["outbounds"].([]any) {
		om := o.(map[string]any)
		if om["tag"] == tag {
			return om
		}
	}
	return nil
}

func TestTunInbound(t *testing.T) {
	m := build(t, base(t))
	in := inbound(m)
	if in["protocol"] != "tun" {
		t.Fatalf("protocol = %v", in["protocol"])
	}
	st := in["settings"].(map[string]any)
	if st["name"] != TunName {
		t.Fatalf("name = %v", st["name"])
	}
	if st["autoOutboundsInterface"] != "auto" {
		t.Fatalf("autoOutboundsInterface = %v", st["autoOutboundsInterface"])
	}
	routes, _ := st["autoSystemRoutingTable"].([]any)
	if len(routes) != 2 {
		t.Fatalf("autoSystemRoutingTable = %v", st["autoSystemRoutingTable"])
	}
	if _, ok := st["autoSystemWfpBlockLeak"]; ok {
		t.Fatal("WFP не должен включаться по умолчанию")
	}
	sn := in["sniffing"].(map[string]any)
	if sn["routeOnly"] != true {
		t.Fatalf("routeOnly = %v", sn["routeOnly"])
	}
}

func TestWFPOptIn(t *testing.T) {
	p := base(t)
	p.BlockDNSLeak = true
	st := inbound(build(t, p))["settings"].(map[string]any)
	if _, ok := st["autoSystemWfpBlockLeak"]; !ok {
		t.Fatal("autoSystemWfpBlockLeak должен быть при BlockDNSLeak")
	}
}

func TestOutboundXHTTPReality(t *testing.T) {
	m := build(t, base(t))
	o := outbound(m, "proxy")
	if o == nil || o["protocol"] != "vless" {
		t.Fatalf("outbound proxy: %v", o)
	}
	ss := o["streamSettings"].(map[string]any)
	if ss["network"] != "xhttp" || ss["security"] != "reality" {
		t.Fatalf("streamSettings: %v", ss)
	}
	xs := ss["xhttpSettings"].(map[string]any)
	if xs["path"] != "/x" {
		t.Fatalf("xhttpSettings: %v", xs)
	}
	rs := ss["realitySettings"].(map[string]any)
	if rs["publicKey"] != "PUB" || rs["serverName"] != "front.example" || rs["shortId"] != "ab" {
		t.Fatalf("realitySettings: %v", rs)
	}
}

func TestMethodKeyVariant(t *testing.T) {
	p := base(t)
	p.Server = mustServer(t, "vless://"+id+"@host.example:443?type=tcp&security=tls&sni=host.example#x")
	ss := outbound(build(t, p), "proxy")["streamSettings"].(map[string]any)
	if _, ok := ss["method"]; ok {
		t.Fatalf("без UseMethodKey ключа method быть не должно: %v", ss)
	}
	p.UseMethodKey = true
	ss = outbound(build(t, p), "proxy")["streamSettings"].(map[string]any)
	if _, ok := ss["method"]; !ok {
		t.Fatalf("с UseMethodKey ожидался ключ method: %v", ss)
	}
	if _, ok := ss["network"]; ok {
		t.Fatalf("с UseMethodKey ключа network быть не должно: %v", ss)
	}
}

func TestRealityServerName(t *testing.T) {
	p := Params{
		Server:      mustServer(t, "vless://"+id+"@vpn.example.org:443?type=tcp&security=reality&pbk=PUB#x"),
		ConnectAddr: "203.0.113.7",
		TunDNS:      []string{"1.1.1.1"},
	}
	raw, _ := json.Marshal(outbound(build(t, p), "proxy"))
	s := string(raw)
	if !strings.Contains(s, `"serverName":"vpn.example.org"`) || !strings.Contains(s, "203.0.113.7") {
		t.Fatalf("домен без sni: %s", s)
	}
	p.Server = mustServer(t, "vless://"+id+"@vpn.example.org:443?type=tcp&security=reality&pbk=PUB&sni=www.example.com#x")
	raw, _ = json.Marshal(outbound(build(t, p), "proxy"))
	if !strings.Contains(string(raw), `"serverName":"www.example.com"`) {
		t.Fatalf("явный sni: %s", raw)
	}
	p.Server = mustServer(t, "vless://"+id+"@203.0.113.10:443?type=tcp&security=reality&pbk=PUB#x")
	p.ConnectAddr = "203.0.113.10"
	raw, _ = json.Marshal(outbound(build(t, p), "proxy"))
	s = string(raw)
	if strings.Contains(s, `"serverName":"203.0.113.10"`) || !strings.Contains(s, `"serverName":""`) {
		t.Fatalf("хост-IP без sni: %s", s)
	}
}

func TestFinalMaskPassthrough(t *testing.T) {
	fm := `{"tcp":[{"type":"fragment"}]}`
	enc := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(fm, "{", "%7B"), "}", "%7D"), `"`, "%22")
	with := build(t, Params{
		Server: mustServer(t, "vless://"+id+"@h.example:443?type=tcp&security=reality&pbk=PUB&sni=h.example&fm="+enc+"#x"),
		TunDNS: []string{"1.1.1.1"},
	})
	ss := outbound(with, "proxy")["streamSettings"].(map[string]any)
	mask, ok := ss["finalmask"].(map[string]any)
	if !ok || mask["tcp"] == nil {
		t.Fatalf("finalmask: %#v", ss["finalmask"])
	}
	without := build(t, Params{
		Server: mustServer(t, "vless://"+id+"@h.example:443?type=tcp&security=reality&pbk=PUB&sni=h.example#x"),
		TunDNS: []string{"1.1.1.1"},
	})
	ss = outbound(without, "proxy")["streamSettings"].(map[string]any)
	if _, ok := ss["finalmask"]; ok {
		t.Fatalf("без fm ключа finalmask быть не должно: %#v", ss["finalmask"])
	}
}

func TestReplacedAddressKeepsSNI(t *testing.T) {
	p := Params{
		Server:      mustServer(t, "vless://"+id+"@vpn.example.org:443?type=tcp&security=tls#x"), // sni не задан
		ConnectAddr: "203.0.113.7",
		TunDNS:      []string{"1.1.1.1"},
	}
	o := outbound(build(t, p), "proxy")
	raw, _ := json.Marshal(o)
	s := string(raw)
	if !strings.Contains(s, "203.0.113.7") {
		t.Fatalf("адрес не подменён: %s", s)
	}
	if !strings.Contains(s, `"serverName":"vpn.example.org"`) {
		t.Fatalf("SNI должен остаться исходным именем: %s", s)
	}
}

func TestRoutingRules(t *testing.T) {
	p := base(t)
	p.BypassRU = true
	p.BypassDomains = []string{"domain:ru", "domain:su"}
	p.IPv6Block = true
	p.BlockQUIC = true
	raw, _ := json.Marshal(build(t, p)["routing"])
	s := string(raw)
	for _, want := range []string{"geoip:private", "domain:ru", "geoip:ru", `"::/0"`, `"udp"`, "443"} {
		if !strings.Contains(s, want) {
			t.Errorf("в маршрутах нет %q:\n%s", want, s)
		}
	}
}

func TestNoGeoDropsGeoRules(t *testing.T) {
	p := base(t)
	p.BypassRU = true
	p.BypassDomains = []string{"domain:ru"}
	p.NoGeo = true
	raw, _ := json.Marshal(build(t, p)["routing"])
	// geoip:private встроен в ядро Xray и не требует geoip.dat, его оставляем.
	cleaned := strings.ReplaceAll(string(raw), "geoip:private", "")
	if strings.Contains(cleaned, "geoip:") || strings.Contains(cleaned, "geosite:") {
		t.Fatalf("при NoGeo не должно быть geoip/geosite (кроме geoip:private): %s", raw)
	}
}

func TestBypassOffMeansNoDirectRU(t *testing.T) {
	p := base(t)
	p.BypassRU = false
	raw, _ := json.Marshal(build(t, p)["routing"])
	if strings.Contains(string(raw), "geoip:ru") {
		t.Fatalf("bypass_ru выключен, но geoip:ru есть: %s", raw)
	}
}

func TestJSONOutboundPassthrough(t *testing.T) {
	body := `{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"j.example","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{}}}]}`
	res, err := sub.Decode([]byte(body))
	if err != nil || len(res.Servers) != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	p := Params{Server: res.Servers[0], ConnectAddr: "198.51.100.9", TunDNS: []string{"1.1.1.1"}}
	o := outbound(build(t, p), "proxy")
	raw, _ := json.Marshal(o)
	s := string(raw)
	if !strings.Contains(s, "198.51.100.9") || !strings.Contains(s, `"serverName":"j.example"`) {
		t.Fatalf("json-outbound: %s", s)
	}
}

func TestIsIP(t *testing.T) {
	for _, s := range []string{"1.2.3.4", "2001:db8::1", "[2001:db8::1]"} {
		if !IsIP(s) {
			t.Errorf("%s должен быть IP", s)
		}
	}
	if IsIP("example.com") {
		t.Error("example.com — не IP")
	}
}

// Если у компьютера нет рабочего IPv6, он не заводится в TUN: иначе туннель «принимает» соединение,
// прямой путь не работает, и приложения зависают вместо перехода на IPv4 (так не открывались yandex.ru, vk.com, apple.com).
func TestNoIPv6InTunWhenUnusable(t *testing.T) {
	p := base(t)
	st := inbound(build(t, p))["settings"].(map[string]any)
	if got := st["autoSystemRoutingTable"].([]any); len(got) != 2 {
		t.Fatalf("по умолчанию маршрутов должно быть два (IPv4 и IPv6): %v", got)
	}
	p.IPv6Unusable, p.IPv6Block = true, true
	st = inbound(build(t, p))["settings"].(map[string]any)
	routes := st["autoSystemRoutingTable"].([]any)
	if len(routes) != 1 || routes[0] != "0.0.0.0/0" {
		t.Fatalf("маршрут ::/0 не должен попадать в TUN: %v", routes)
	}
	if gw := st["gateway"].([]any); len(gw) != 1 {
		t.Fatalf("у TUN не должно быть IPv6-шлюза: %v", gw)
	}
}

func finalTag(m map[string]any) string {
	rs := m["routing"].(map[string]any)["rules"].([]any)
	return rs[len(rs)-1].(map[string]any)["outboundTag"].(string)
}

func TestModes(t *testing.T) {
	comp := &rules.Compiled{Rules: []map[string]any{{"type": "field", "domain": []string{"domain:ru"}, "outboundTag": "direct"},
		{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}}, DNSHijack: true, DNS: map[string]any{"servers": []string{"1.1.1.1"}}}
	p := base(t)
	p.Rules = comp
	// по правилам: правила из конфига и DNS-модуль
	m := build(t, p)
	if _, ok := m["dns"]; !ok || len(m["routing"].(map[string]any)["rules"].([]any)) != 2 {
		t.Fatalf("в режиме «по правилам» должны действовать правила и DNS конфига: %v", m["routing"])
	}
	// всё через VPN
	p.Mode = "global"
	m = build(t, p)
	if finalTag(m) != "proxy" {
		t.Fatalf("global: итог %s", finalTag(m))
	}
	if _, ok := m["dns"]; ok {
		t.Fatal("в режиме global правила конфига (и их DNS) не применяются")
	}
	raw, _ := json.Marshal(m["routing"])
	if strings.Contains(string(raw), "domain:ru") || !strings.Contains(string(raw), "geoip:private") {
		t.Fatalf("global: лишние правила или нет частных адресов: %s", raw)
	}
	// всё напрямую
	p.Mode = "direct"
	if got := finalTag(build(t, p)); got != "direct" {
		t.Fatalf("direct: итог %s", got)
	}
}

func TestKillSwitchAndRouteLog(t *testing.T) {
	p := base(t)
	st := inbound(build(t, p))["settings"].(map[string]any)
	if _, ok := st["autoSystemWfpBlockLeak"]; ok {
		t.Fatal("Kill Switch по умолчанию выключен")
	}
	p.KillSwitch = true
	st = inbound(build(t, p))["settings"].(map[string]any)
	if v, _ := st["autoSystemWfpBlockLeak"].([]any); len(v) != 1 || v[0] != "allexceptlan" {
		t.Fatalf("Kill Switch: %v", st["autoSystemWfpBlockLeak"])
	}
	// журнал маршрутов: Xray пишет уровень info (шум отфильтровывает служба)
	p = base(t)
	p.LogLevel, p.RouteLog = "warning", true
	if lv := build(t, p)["log"].(map[string]any)["loglevel"]; lv != "info" {
		t.Fatalf("уровень лога при RouteLog: %v", lv)
	}
	p.LogLevel, p.RouteLog = "debug", true
	if lv := build(t, p)["log"].(map[string]any)["loglevel"]; lv != "debug" {
		t.Fatalf("debug не должен понижаться: %v", lv)
	}
}
