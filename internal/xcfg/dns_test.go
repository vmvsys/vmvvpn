package xcfg

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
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
