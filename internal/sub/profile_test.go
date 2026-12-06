package sub

import (
	"strings"
	"testing"
)

func TestClassifyTwoProfilesEachGetAColor(t *testing.T) {
	lines := []string{
		"vless://" + uuid + "@vpn.example.org:443?type=xhttp&security=reality&pbk=PUB&fp=chrome&sni=www.example.com&path=%2Fx#2053-user@example.com",
		"vless://" + uuid + "@vpn.example.org:9443?type=xhttp&security=tls&sni=vpn.example.org&fp=chrome&path=%2Fx&mode=auto#9443",
	}
	res, err := Decode([]byte(strings.Join(lines, "\n")))
	if err != nil || len(res.Servers) != 2 {
		t.Fatalf("подписка: %v %+v", err, res.Servers)
	}
	first := Classify(res.Servers[0])
	second := Classify(res.Servers[1])
	if first.Level != MarkOK {
		t.Fatalf("2053: %+v", first)
	}
	if second.Level != MarkBad || len(second.Codes) != 1 || second.Codes[0] != CodePlain {
		t.Fatalf("9443: %+v", second)
	}
	if first.Level == second.Level {
		t.Fatal("у двух профилей должен быть свой цвет")
	}
}

func TestClassify(t *testing.T) {
	ok := func(s Server) {
		t.Helper()
		m := Classify(s)
		if m.Level != MarkOK || len(m.Codes) != 0 {
			t.Fatalf("зелёный без текста: %+v -> %+v", s, m)
		}
	}
	ok(Server{Security: "reality", Finger: "", SNI: "www.example.com", Address: "203.0.113.10"})
	ok(Server{Security: "REALITY", Finger: "chrome", SNI: "www.example.com"})
	ok(Server{Security: "reality", Finger: "Firefox", SNI: "www.example.com"})
	ok(Server{Security: "reality", Finger: "Safari", SNI: "www.example.com"})
	ok(Server{Security: "reality", Finger: "chrome", Address: "vpn.example.com"}) // пустой sni, домен уже подставляется
	ok(Server{Security: "reality", Finger: "", Address: "vpn.example.com"})

	warn := Classify(Server{Security: "reality", Finger: "ios", SNI: "www.example.com"})
	if warn.Level != MarkWarn || len(warn.Codes) != 1 || warn.Codes[0] != CodeOldFP {
		t.Fatalf("ios: %+v", warn)
	}
	qq := Classify(Server{Security: "reality", Finger: "QQ", SNI: "www.example.com", Address: "vpn.example.com"})
	if qq.Level != MarkWarn || qq.Codes[0] != CodeOldFP {
		t.Fatalf("qq и пустой sni на домене не красный: %+v", qq)
	}

	syn := Classify(Server{Security: "reality", Finger: "random", SNI: "www.example.com"})
	if syn.Level != MarkBad || syn.Codes[0] != CodeSynthetic {
		t.Fatalf("random: %+v", syn)
	}
	syn2 := Classify(Server{Security: "tls", Finger: "randomized", SNI: "www.example.com"})
	if syn2.Level != MarkBad || len(syn2.Codes) != 2 || syn2.Codes[0] != CodePlain || syn2.Codes[1] != CodeSynthetic {
		t.Fatalf("randomized на tls: %+v", syn2)
	}

	ip := Classify(Server{Security: "reality", Finger: "chrome", Address: "203.0.113.10"})
	if ip.Level != MarkBad || len(ip.Codes) != 1 || ip.Codes[0] != CodeSNIIP {
		t.Fatalf("ip без sni: %+v", ip)
	}
	ip6 := Classify(Server{Security: "reality", Finger: "chrome", Address: "[2001:db8::1]"})
	if ip6.Level != MarkBad || ip6.Codes[0] != CodeSNIIP {
		t.Fatalf("ipv6 без sni: %+v", ip6)
	}

	plain := Classify(Server{Security: "none", Finger: "chrome", SNI: "www.example.com"})
	if plain.Level != MarkBad || plain.Codes[0] != CodePlain {
		t.Fatalf("none: %+v", plain)
	}
	empty := Classify(Server{Security: "", Finger: "safari", SNI: "www.example.com"})
	if empty.Level != MarkBad || empty.Codes[0] != CodePlain {
		t.Fatalf("пустой security: %+v", empty)
	}

	both := Classify(Server{Security: "none", Finger: "random"})
	if both.Level != MarkBad || len(both.Codes) != 2 || both.Codes[0] != CodePlain || both.Codes[1] != CodeSynthetic {
		t.Fatalf("plain и synthetic: %+v", both)
	}
	mix := Classify(Server{Security: "reality", Finger: "ios", Address: "198.51.100.8"})
	if mix.Level != MarkBad || len(mix.Codes) != 2 || mix.Codes[0] != CodeSNIIP || mix.Codes[1] != CodeOldFP {
		t.Fatalf("sni-ip важнее цвета ios: %+v", mix)
	}

	body := `{"outbounds":[
	  {"tag":"good","protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443}]},
	   "streamSettings":{"security":"reality","realitySettings":{"serverName":"www.example.com","fingerprint":"chrome"}}},
	  {"tag":"old","protocol":"vless","settings":{"vnext":[{"address":"b.example","port":9443}]},
	   "streamSettings":{"security":"reality","realitySettings":{"serverName":"www.example.com","fingerprint":"ios"}}}
	]}`
	res, err := Decode([]byte(body))
	if err != nil || len(res.Servers) != 2 {
		t.Fatalf("json: %v %+v", err, res.Servers)
	}
	good := Classify(res.Servers[0])
	old := Classify(res.Servers[1])
	if good.Level != MarkOK || len(good.Codes) != 0 {
		t.Fatalf("json good: %+v", good)
	}
	if old.Level != MarkWarn || len(old.Codes) != 1 || old.Codes[0] != CodeOldFP {
		t.Fatalf("json old: %+v", old)
	}

	tls := Classify(Server{Security: "tls", Finger: "chrome", SNI: "www.example.com"})
	if tls.Level != MarkBad || len(tls.Codes) != 1 || tls.Codes[0] != CodePlain {
		t.Fatalf("tls без REALITY должен быть красным: %+v", tls)
	}
	other := Classify(Server{Security: "reality", Finger: "edge", SNI: "www.example.com"})
	if other.Level != "" || len(other.Codes) != 0 {
		t.Fatalf("неизвестный fp без оценки: %+v", other)
	}
}
