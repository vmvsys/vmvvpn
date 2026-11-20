package xcfg

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"vmvvpn/internal/rules"
	"vmvvpn/internal/testx"
)

func dnsQueryFor(id uint16, name string) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// firstA достаёт первый IPv4-адрес из ответа DNS.
func firstA(resp []byte) string {
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[6:]) == 0 {
		return ""
	}
	pos := 12
	for pos < len(resp) && resp[pos] != 0 { // вопрос
		pos += int(resp[pos]) + 1
	}
	pos += 5
	for i := 0; i < int(binary.BigEndian.Uint16(resp[6:])) && pos+12 <= len(resp); i++ {
		if resp[pos]&0xC0 == 0xC0 {
			pos += 2
		} else {
			for pos < len(resp) && resp[pos] != 0 {
				pos += int(resp[pos]) + 1
			}
			pos++
		}
		typ := binary.BigEndian.Uint16(resp[pos:])
		l := int(binary.BigEndian.Uint16(resp[pos+8:]))
		if typ == 1 && l == 4 && pos+10+4 <= len(resp) {
			return net.IP(resp[pos+10 : pos+14]).String()
		}
		pos += 10 + l
	}
	return ""
}

// [Host] и перехват DNS проверяются на настоящем Xray: вход TUN подменяется dokodemo-door с тем же тегом,
// поэтому правила маршрутизации и DNS-модуль работают ровно так, как при TUN.
func TestHostsAndDNSHijackAtRuntime(t *testing.T) {
	testx.Xray(t)
	text := "[General]\ndns-server = 1.1.1.1\n[Host]\nintra.example = 10.9.8.7\n*.corp.example = 10.1.1.1\n[Rule]\nFINAL,PROXY\n"
	comp, err := rules.Build(context.Background(), text, nil, rules.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !comp.DNSHijack {
		t.Fatal("ожидался перехват DNS")
	}
	srv := mustServer(t, "vless://"+id+"@127.0.0.1:443?type=tcp&security=none#x")
	data, err := Build(Params{Server: srv, Rules: comp, TunDNS: []string{"1.1.1.1"}, LogLevel: "warning"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	json.Unmarshal(data, &cfg)
	port := freePort(t)
	cfg["inbounds"] = []any{map[string]any{"tag": "tun-in", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
		"settings": map[string]any{"address": "8.8.8.8", "port": 53, "network": "udp"}}}
	startXray(t, "client", cfg, 0)

	ask := func(name string) string {
		conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		buf := make([]byte, 2048)
		for try := 0; try < 6; try++ {
			conn.Write(dnsQueryFor(0x1234, name))
			conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			if n, err := conn.Read(buf); err == nil {
				return firstA(buf[:n])
			}
		}
		return ""
	}
	if got := ask("intra.example"); got != "10.9.8.7" {
		t.Errorf("[Host] intra.example → %q, ожидалось 10.9.8.7", got)
	}
	if got := ask("www.corp.example"); got != "10.1.1.1" {
		t.Errorf("[Host] *.corp.example → %q, ожидалось 10.1.1.1", got)
	}
}

// Пока IPv6 заблокирован, приложения не должны получать AAAA-записи: иначе они пробуют IPv6, «подключаются»
// к TUN и после блокировки не переходят на IPv4 (так не открывались сайты с AAAA, когда у провайдера нет IPv6).
func TestNoAAAAWhileIPv6Blocked(t *testing.T) {
	testx.Xray(t)
	text := "[General]\nipv6 = true\n[Host]\ndual.example = 10.1.1.1, 2001:db8::1\n[Rule]\nFINAL,PROXY\n"
	comp, err := rules.Build(context.Background(), text, nil, rules.Options{IPv6Block: true})
	if err != nil {
		t.Fatal(err)
	}
	if !comp.IPv6Block || !comp.DNSHijack || comp.DNS["queryStrategy"] != "UseIPv4" {
		t.Fatalf("ipv6 = true в конфиге не должен отменять блокировку: block=%v hijack=%v dns=%v", comp.IPv6Block, comp.DNSHijack, comp.DNS)
	}
	srv := mustServer(t, "vless://"+id+"@127.0.0.1:443?type=tcp&security=none#x")
	data, err := Build(Params{Server: srv, Rules: comp, TunDNS: []string{"1.1.1.1"}, LogLevel: "warning"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	json.Unmarshal(data, &cfg)
	port := freePort(t)
	cfg["inbounds"] = []any{map[string]any{"tag": "tun-in", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
		"settings": map[string]any{"address": "8.8.8.8", "port": 53, "network": "udp"}}}
	startXray(t, "client", cfg, 0)

	query := func(qtype uint16) (answers int, ok bool) {
		conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		q := dnsQueryFor(0x4321, "dual.example")
		binary.BigEndian.PutUint16(q[len(q)-4:], qtype)
		buf := make([]byte, 2048)
		for try := 0; try < 6; try++ {
			conn.Write(q)
			conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			if n, err := conn.Read(buf); err == nil && n >= 12 {
				return int(binary.BigEndian.Uint16(buf[6:])), true
			}
		}
		return 0, false
	}
	if n, ok := query(1); !ok || n == 0 {
		t.Fatalf("A-запрос: ответов %d, получен=%v", n, ok)
	}
	if n, ok := query(28); !ok {
		t.Fatal("AAAA-запрос остался без ответа: приложение будет ждать тайм-аут")
	} else if n != 0 {
		t.Fatalf("AAAA-запрос вернул %d записей при заблокированном IPv6", n)
	}
}

// fakeDNS — DNS-сервер «провайдера»: на любой A-запрос отвечает 10.9.9.9 и запоминает имена.
type fakeDNS struct {
	conn  *net.UDPConn
	mu    sync.Mutex
	names []string
}

func startFakeDNS(t *testing.T) *fakeDNS {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDNS{conn: conn}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			// имя из вопроса
			var name []string
			pos := 12
			for pos < len(q) && q[pos] != 0 {
				l := int(q[pos])
				if pos+1+l > len(q) {
					break
				}
				name = append(name, string(q[pos+1:pos+1+l]))
				pos += l + 1
			}
			f.mu.Lock()
			f.names = append(f.names, strings.Join(name, "."))
			f.mu.Unlock()
			qEnd := pos + 5
			if qEnd > len(q) {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[pos+1:])
			resp := append([]byte(nil), q[:qEnd]...)
			resp[2], resp[3] = 0x81, 0x80
			resp[6], resp[7], resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0, 0, 0
			if qtype == 1 {
				resp[7] = 1
				resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 9, 9, 9)
			}
			conn.WriteToUDP(resp, addr)
		}
	}()
	return f
}

func (f *fakeDNS) asked(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.names {
		if n == name {
			return true
		}
	}
	return false
}

// dns-direct-system: домены правил DIRECT разрешаются DNS провайдера (напрямую), остальные — через VPN.
func TestDirectDNSAtRuntime(t *testing.T) {
	testx.Xray(t)
	isp := startFakeDNS(t)
	ispAddr := isp.conn.LocalAddr().String() // 127.0.0.1:порт
	text := "[General]\ndns-direct-system = true\n[Rule]\nDOMAIN-SUFFIX,bank.example,DIRECT\nFINAL,PROXY\n"
	comp, err := rules.Build(context.Background(), text, nil, rules.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !comp.DirectDNS {
		t.Fatal("ожидался dns-direct-system")
	}
	srv := mustServer(t, "vless://"+id+"@127.0.0.1:443?type=tcp&security=none#x")
	data, err := Build(Params{Server: srv, Rules: comp, TunDNS: []string{"1.1.1.1"}, LogLevel: "warning", DirectDNS: []string{ispAddr}})
	if err != nil {
		t.Fatal(err)
	}
	// конфиг содержит сервер провайдера с доменами и правило «напрямую» для запросов к нему
	if !strings.Contains(string(data), "domain:bank.example") || !strings.Contains(string(data), `"skipFallback": true`) {
		t.Fatalf("в конфиге нет DNS провайдера для прямых доменов:\n%s", data)
	}
	var cfg map[string]any
	json.Unmarshal(data, &cfg)
	port := freePort(t)
	cfg["inbounds"] = []any{map[string]any{"tag": "tun-in", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
		"settings": map[string]any{"address": "8.8.8.8", "port": 53, "network": "udp"}}}
	startXray(t, "client", cfg, 0)

	ask := func(name string, tries int) string {
		conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		buf := make([]byte, 2048)
		for try := 0; try < tries; try++ {
			conn.Write(dnsQueryFor(0x2222, name))
			conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			if n, err := conn.Read(buf); err == nil {
				return firstA(buf[:n])
			}
		}
		return ""
	}
	if got := ask("www.bank.example", 6); got != "10.9.9.9" {
		t.Fatalf("домен из правила DIRECT должен разрешаться DNS провайдера: получено %q", got)
	}
	if !isp.asked("www.bank.example") {
		t.Fatal("запрос до DNS провайдера не дошёл")
	}
	// остальные домены DNS провайдера не касаются (они идут в DNS через VPN; в тесте VPN-сервера нет)
	ask("other.example", 1)
	if isp.asked("other.example") {
		t.Fatal("домен не из правил DIRECT не должен спрашиваться у DNS провайдера")
	}
}

// Конфиг с DNS провайдера для прямых доменов принимает настоящий Xray.
func TestDirectDNSConfigPassesXrayTest(t *testing.T) {
	testx.Xray(t)
	text := "[General]\ndns-direct-system = true\n[Rule]\nDOMAIN-SUFFIX,bank.example,DIRECT\nDOMAIN-KEYWORD,sber,DIRECT\nFINAL,PROXY\n"
	comp, err := rules.Build(context.Background(), text, nil, rules.Options{IPv6Block: true})
	if err != nil {
		t.Fatal(err)
	}
	srv := mustServer(t, "vless://"+id+"@host.example:443?type=xhttp&security=tls&sni=host.example&path=%2Fx&mode=auto#f")
	for _, dnsList := range [][]string{{"77.88.8.8"}, {"192.168.1.1", "77.88.8.8:5353"}, nil} {
		data, err := Build(Params{Server: srv, Rules: comp, TunDNS: []string{"1.1.1.1"}, LogLevel: "warning", DirectDNS: dnsList})
		if err != nil {
			t.Fatal(err)
		}
		out, err := testx.CheckConfig(t, data)
		if err != nil || !strings.Contains(out, "Configuration OK") {
			t.Fatalf("xray отклонил конфиг (DirectDNS=%v): %v\n%s\n%s", dnsList, err, out, data)
		}
	}
}

// Публичный DNS на адаптере (8.8.8.8) может совпасть с резервным DNS для сайтов через VPN. Маршрутизация должна идти по
// метке сервера, а не по адресу, иначе DNS-запросы для сайтов через VPN уйдут напрямую.
func TestDirectDNSRoutesByTagNotByIP(t *testing.T) {
	testx.Xray(t)
	text := "[General]\ndns-direct-system = true\n[Rule]\nDOMAIN-SUFFIX,bank.example,DIRECT\nFINAL,PROXY\n"
	comp, err := rules.Build(context.Background(), text, nil, rules.Options{IPv6Block: true, FallbackDNS: []string{"1.1.1.1", "8.8.8.8"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := mustServer(t, "vless://"+id+"@host.example:443?type=xhttp&security=tls&sni=host.example&path=%2Fx&mode=auto#f")
	data, err := Build(Params{Server: srv, Rules: comp, TunDNS: []string{"1.1.1.1"}, LogLevel: "warning", DirectDNS: []string{"8.8.8.8", "1.1.1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	json.Unmarshal(data, &cfg)
	var tagged, byIP int
	for _, r := range cfg["routing"].(map[string]any)["rules"].([]any) {
		m := r.(map[string]any)
		tags, _ := m["inboundTag"].([]any)
		for _, tg := range tags {
			if tg == DirectDNSTag {
				tagged++
				if _, has := m["ip"]; has || m["outboundTag"] != "direct" {
					t.Errorf("правило для DNS провайдера: %v", m)
				}
			}
		}
		if ips, ok := m["ip"].([]any); ok && len(tags) == 1 && tags[0] == rules.TagDNSInternal {
			byIP++
			t.Errorf("запросы DNS-модуля не должны направляться по IP: %v", ips)
		}
	}
	if tagged != 1 || byIP != 0 {
		t.Fatalf("правил по метке %d (ожидалось 1), по IP %d", tagged, byIP)
	}
	servers := cfg["dns"].(map[string]any)["servers"].([]any)
	first := servers[0].(map[string]any)
	if first["tag"] != DirectDNSTag || first["skipFallback"] != true {
		t.Fatalf("первый DNS-сервер: %v", first)
	}
	if out, err := testx.CheckConfig(t, data); err != nil || !strings.Contains(out, "Configuration OK") {
		t.Fatalf("xray отклонил конфиг: %v\n%s", err, out)
	}
}
