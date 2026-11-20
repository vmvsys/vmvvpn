package xcfg

import (
	"strings"
	"testing"

	"vmvvpn/internal/testx"
)

// Каждый вариант сервера и каждый переключатель прогоняется через настоящий `xray run -test`.
func TestXrayAcceptsGeneratedConfigs(t *testing.T) {
	testx.Xray(t)
	links := map[string]string{
		"reality-xhttp-auto":   "vless://" + id + "@203.0.113.10:443?type=xhttp&security=reality&pbk=wyrTc-dGaBvkzL1GmgYqrcwPKHuiFxUeD1dnzHFRHE8&sid=ab12&sni=www.example.com&fp=chrome&flow=xtls-rprx-vision&path=%2Fx&mode=auto#a",
		"reality-xhttp-packet": "vless://" + id + "@203.0.113.10:443?type=xhttp&security=reality&pbk=wyrTc-dGaBvkzL1GmgYqrcwPKHuiFxUeD1dnzHFRHE8&sid=ab12&sni=www.example.com&path=%2Fx&mode=packet-up#b",
		"reality-xhttp-stream": "vless://" + id + "@203.0.113.10:443?type=xhttp&security=reality&pbk=wyrTc-dGaBvkzL1GmgYqrcwPKHuiFxUeD1dnzHFRHE8&sid=ab12&sni=www.example.com&path=%2Fx&mode=stream-up#c",
		"reality-xhttp-one":    "vless://" + id + "@203.0.113.10:443?type=xhttp&security=reality&pbk=wyrTc-dGaBvkzL1GmgYqrcwPKHuiFxUeD1dnzHFRHE8&sid=ab12&sni=www.example.com&path=%2Fx&mode=stream-one#d",
		"reality-xhttp-extra":  "vless://" + id + "@203.0.113.10:443?type=xhttp&security=reality&pbk=wyrTc-dGaBvkzL1GmgYqrcwPKHuiFxUeD1dnzHFRHE8&sid=ab12&sni=www.example.com&path=%2Fx&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Afalse%7D#e",
		"tls-xhttp":            "vless://" + id + "@host.example:443?type=xhttp&security=tls&sni=host.example&fp=chrome&alpn=h2&path=%2Fx&mode=auto#f",
		"tls-ws":               "vless://" + id + "@host.example:443?type=ws&security=tls&sni=host.example&path=%2Fws&host=host.example#g",
		"tls-grpc":             "vless://" + id + "@host.example:443?type=grpc&security=tls&sni=host.example&serviceName=svc&mode=multi#h",
		"reality-raw-vision":   "vless://" + id + "@203.0.113.10:443?type=tcp&security=reality&pbk=wyrTc-dGaBvkzL1GmgYqrcwPKHuiFxUeD1dnzHFRHE8&sid=ab12&sni=www.example.com&flow=xtls-rprx-vision#i",
	}
	for name, link := range links {
		for _, variant := range []struct {
			n string
			f func(*Params)
		}{
			{"default", func(*Params) {}},
			{"block-all", func(p *Params) { p.IPv6Block, p.BlockQUIC, p.BlockDNSLeak = true, true, true }},
			{"xudp", func(p *Params) { p.UDPMode = "xudp" }},
			{"mode-global", func(p *Params) { p.Mode, p.IPv6Block, p.BlockQUIC = "global", true, true }},
			{"mode-direct", func(p *Params) { p.Mode = "direct" }},
			{"killswitch-routelog", func(p *Params) { p.KillSwitch, p.RouteLog = true, true }},
		} {
			t.Run(name+"/"+variant.n, func(t *testing.T) {
				p := Params{Server: mustServer(t, link), TunDNS: []string{"1.1.1.1"}, LogLevel: "warning", BypassRU: true,
					BypassDomains: []string{"domain:ru"}}
				variant.f(&p)
				data, err := Build(p)
				if err != nil {
					t.Fatal(err)
				}
				out, err := testx.CheckConfig(t, data)
				if err != nil || !strings.Contains(out, "Configuration OK") {
					t.Fatalf("xray отклонил конфиг: %v\n%s\n%s", err, out, data)
				}
			})
		}
	}
}
