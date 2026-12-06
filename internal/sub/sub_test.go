package sub

import (
	"encoding/base64"
	"strings"
	"testing"
)

const uuid = "11111111-2222-3333-4444-555555555555"

func TestParseRealityVision(t *testing.T) {
	l := "vless://" + uuid + "@example.com:443?type=tcp&security=reality&pbk=PUBKEY&fp=firefox&sni=www.microsoft.com&sid=ab12&flow=xtls-rprx-vision&encryption=none&spx=%2F#My%20Server"
	s, err := ParseLink(l)
	if err != nil {
		t.Fatal(err)
	}
	if s.Address != "example.com" || s.Port != 443 || s.ID != uuid {
		t.Fatalf("база: %+v", s)
	}
	if s.Security != "reality" || s.PublicKey != "PUBKEY" || s.ShortID != "ab12" || s.SNI != "www.microsoft.com" || s.Finger != "firefox" {
		t.Fatalf("reality: %+v", s)
	}
	if s.Flow != "xtls-rprx-vision" || s.Remark != "My Server" || s.SpiderX != "/" {
		t.Fatalf("прочее: %+v", s)
	}
	if s.Network != "raw" && s.Network != "tcp" {
		t.Fatalf("network = %q", s.Network)
	}
}

func TestParseXHTTPRealityExtraUnicode(t *testing.T) {
	extra := `{"xPaddingBytes":"100-1000","noGRPCHeader":false}`
	l := "vless://" + uuid + "@host.example:8443?type=xhttp&security=reality&pbk=K&sni=a.example&path=%2Fxh&mode=packet-up&host=cdn.example&extra=" +
		strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(extra, "{", "%7B"), "}", "%7D"), `"`, "%22") + "#%F0%9F%87%A9%F0%9F%87%AA%20Germany"
	s, err := ParseLink(l)
	if err != nil {
		t.Fatal(err)
	}
	if s.Network != "xhttp" || s.Path != "/xh" || s.Mode != "packet-up" || s.Host != "cdn.example" {
		t.Fatalf("xhttp: %+v", s)
	}
	if v, _ := s.Extra["xPaddingBytes"].(string); v != "100-1000" {
		t.Fatalf("extra потерян: %#v", s.Extra)
	}
	if !strings.Contains(s.Remark, "Germany") {
		t.Fatalf("remark: %q", s.Remark)
	}
}

func TestParseFinalMask(t *testing.T) {
	fm := `{"tcp":[{"type":"fragment"}]}`
	enc := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(fm, "{", "%7B"), "}", "%7D"), `"`, "%22")
	s, err := ParseLink("vless://" + uuid + "@h.example:443?type=tcp&security=reality&pbk=K&sni=h.example&fm=" + enc + "#x")
	if err != nil {
		t.Fatal(err)
	}
	tcp, _ := s.FinalMask["tcp"].([]any)
	if len(tcp) != 1 {
		t.Fatalf("fm: %#v", s.FinalMask)
	}
	plain, err := ParseLink("vless://" + uuid + "@h.example:443?type=tcp&security=reality&pbk=K&sni=h.example#x")
	if err != nil {
		t.Fatal(err)
	}
	if plain.FinalMask != nil {
		t.Fatalf("без fm поле должно быть пустым: %#v", plain.FinalMask)
	}
	if _, err := ParseLink("vless://" + uuid + "@h.example:443?type=tcp&security=reality&pbk=K&sni=h.example&fm=%5B%5D#x"); err == nil {
		t.Fatal("битый fm должен давать ошибку")
	}
}

func TestParseRealityFingerprint(t *testing.T) {
	base := "vless://" + uuid + "@h.example:443?type=tcp&security=reality&pbk=K&sni=h.example"
	s, err := ParseLink(base + "#x")
	if err != nil || s.Finger != "chrome" {
		t.Fatalf("пустой fp: %+v %v", s, err)
	}
	s, err = ParseLink(base + "&fp=firefox#x")
	if err != nil || s.Finger != "firefox" {
		t.Fatalf("firefox: %+v %v", s, err)
	}
	s, err = ParseLink(base + "&fp=Safari#x")
	if err != nil || s.Finger != "Safari" {
		t.Fatalf("Safari должен сохраниться как в ссылке: %+v %v", s, err)
	}
	for _, fp := range []string{"ios", "qq", "random", "randomized"} {
		s, err = ParseLink(base + "&fp=" + fp + "#x")
		if err != nil || s.Finger != fp {
			t.Errorf("fp=%s на REALITY должен сохраниться: %+v %v", fp, s, err)
		}
	}
	if _, err := ParseLink("vless://" + uuid + "@h.example:443?type=tcp&security=tls&fp=ios#x"); err != nil {
		t.Fatalf("fp=ios на TLS допустим: %v", err)
	}
}

func TestParseXHTTPDefaults(t *testing.T) {
	s, err := ParseLink("vless://" + uuid + "@h.example:443?type=xhttp&security=tls&sni=h.example#x")
	if err != nil {
		t.Fatal(err)
	}
	if s.Path != "/" || s.Mode != "auto" {
		t.Fatalf("умолчания: path=%q mode=%q", s.Path, s.Mode)
	}
}

func TestParseIPv6(t *testing.T) {
	s, err := ParseLink("vless://" + uuid + "@[2001:db8::1]:443?type=tcp&security=tls&sni=x.example#v6")
	if err != nil {
		t.Fatal(err)
	}
	if s.Address != "2001:db8::1" || s.Port != 443 {
		t.Fatalf("ipv6: %+v", s)
	}
}

func TestParseRejects(t *testing.T) {
	bad := []string{
		"vmess://abc",
		"vless://" + uuid + "@h:443?type=tcp&security=reality&sni=x",        // нет pbk
		"vless://" + uuid + "@h:443?type=tcp&headerType=http&security=none", // http-обфускация
		"vless://" + uuid + "@h:0?type=tcp",                                 // порт
		"vless://@h:443?type=tcp",                                           // нет uuid
		"vless://" + uuid + "@h:443?type=kcp&security=none",                 // неподдерживаемый транспорт
	}
	for _, l := range bad {
		if _, err := ParseLink(l); err == nil {
			t.Errorf("ожидалась ошибка для %q", l)
		}
	}
}

func link(name string) string {
	return "vless://" + uuid + "@" + name + ".example:443?type=tcp&security=tls&sni=" + name + ".example#" + name
}

func TestDecodeFormats(t *testing.T) {
	plain := link("a") + "\n" + link("b") + "\ntrojan://pw@c.example:443#c\n\n# comment\n"
	cases := map[string]string{
		"plain":     plain,
		"b64std":    base64.StdEncoding.EncodeToString([]byte(plain)),
		"b64raw":    base64.RawStdEncoding.EncodeToString([]byte(plain)),
		"b64url":    base64.URLEncoding.EncodeToString([]byte(plain)),
		"b64rawurl": base64.RawURLEncoding.EncodeToString([]byte(plain)),
		"bom":       "\xEF\xBB\xBF" + plain,
		"crlf":      strings.ReplaceAll(plain, "\n", "\r\n"),
	}
	for name, body := range cases {
		res, err := Decode([]byte(body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(res.Servers) != 2 {
			t.Errorf("%s: серверов %d, ожидалось 2 (skipped=%v)", name, len(res.Servers), res.Skipped)
		}
	}
}

func TestDecodeShadowrocketProfiles(t *testing.T) {
	// Типы, которые Shadowrocket кладёт в подписку как vless:// и которые клиент принимает:
	// tcp+REALITY (в том числе fp=ios из справки Shadowrocket), xhttp, ws, grpc, httpupgrade.
	// Раньше REALITY с fp вне chrome/firefox/safari пропускался, и в списке оставался только второй профиль.
	lines := []string{
		"vless://" + uuid + "@vpn.example.org:443?type=tcp&security=reality&pbk=PUB&fp=ios&sni=www.example.com&sid=ab&flow=xtls-rprx-vision#2053-reality",
		"vless://" + uuid + "@vpn.example.org:9443?type=xhttp&security=tls&sni=vpn.example.org&fp=chrome&path=%2Fx&mode=auto#9443",
		"vless://" + uuid + "@h.example:443?type=xhttp&security=reality&publicKey=PUB&fp=chrome&sni=www.example.com&shortId=ab&path=%2Fx#xhttp-reality",
		"vless://" + uuid + "@h.example:443?type=ws&security=tls&sni=h.example&path=%2Fws#ws",
		"vless://" + uuid + "@h.example:443?type=grpc&security=tls&sni=h.example&serviceName=svc#grpc",
		"vless://" + uuid + "@h.example:443?type=httpupgrade&security=tls&sni=h.example&path=%2Fup#httpupgrade",
	}
	body := strings.Join(lines, "\n")
	res, err := Decode([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 0 {
		t.Fatalf("пропущено: %v", res.Skipped)
	}
	if len(res.Servers) != len(lines) {
		t.Fatalf("серверов %d, ожидалось %d", len(res.Servers), len(lines))
	}
	byName := map[string]Server{}
	for _, s := range res.Servers {
		byName[s.Remark] = s
	}
	if byName["2053-reality"].Security != "reality" || byName["2053-reality"].Finger != "ios" || byName["2053-reality"].Network != "raw" {
		t.Fatalf("reality: %+v", byName["2053-reality"])
	}
	if byName["9443"].Network != "xhttp" || byName["9443"].Port != 9443 {
		t.Fatalf("9443: %+v", byName["9443"])
	}
	if byName["xhttp-reality"].Security != "reality" || byName["xhttp-reality"].PublicKey != "PUB" || byName["xhttp-reality"].ShortID != "ab" {
		t.Fatalf("xhttp reality: %+v", byName["xhttp-reality"])
	}
	for _, name := range []string{"ws", "grpc", "httpupgrade"} {
		if byName[name].Network != name {
			t.Fatalf("%s: %+v", name, byName[name])
		}
	}
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	res2, err := Decode([]byte(enc))
	if err != nil || len(res2.Servers) != len(lines) {
		t.Fatalf("base64: %d %v %v", len(res2.Servers), res2.Skipped, err)
	}
}

func TestDecodeJSONKeepsBothOutbounds(t *testing.T) {
	body := `{"remarks":"panel","outbounds":[
	  {"tag":"reality","protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443}]}},
	  {"tag":"xhttp","protocol":"vless","settings":{"vnext":[{"address":"b.example","port":9443}]}}]}`
	res, err := Decode([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Servers) != 2 {
		t.Fatalf("серверов %d, пропущено %v", len(res.Servers), res.Skipped)
	}
	if res.Servers[0].Remark != "reality" || res.Servers[1].Remark != "xhttp" || res.Servers[1].Port != 9443 {
		t.Fatalf("%+v %+v", res.Servers[0], res.Servers[1])
	}
}

func TestDecodeEmpty(t *testing.T) {
	if _, err := Decode([]byte("  \n")); err == nil {
		t.Fatal("пустой ответ должен давать ошибку")
	}
	if _, err := Decode([]byte("<html>Forbidden</html>")); err == nil {
		t.Fatal("html вместо подписки должен давать ошибку")
	}
}

func TestDecodeJSON(t *testing.T) {
	body := `{"remarks":"JSON srv","outbounds":[
	  {"tag":"direct","protocol":"freedom"},
	  {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"j.example","port":443,"users":[{"id":"` + uuid + `","encryption":"none"}]}]},
	   "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"j.example"},"xhttpSettings":{"path":"/p"}}}]}`
	res, err := Decode([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Servers) != 1 {
		t.Fatalf("серверов %d", len(res.Servers))
	}
	s := res.Servers[0]
	if s.Network != "json" || s.Address != "j.example" || s.Port != 443 || len(s.Outbound) == 0 {
		t.Fatalf("json-сервер: %+v", s)
	}
	if s.Remark != "JSON srv" {
		t.Fatalf("remark: %q", s.Remark)
	}
}

func TestKeyStable(t *testing.T) {
	a, _ := ParseLink(link("a"))
	a2, _ := ParseLink(link("a"))
	b, _ := ParseLink(link("b"))
	if a.Key() != a2.Key() {
		t.Fatal("ключ нестабилен")
	}
	if a.Key() == b.Key() {
		t.Fatal("разные серверы дали один ключ")
	}
}

func TestMaskURL(t *testing.T) {
	m := MaskURL("https://sub.example.com/api/sub/SECRETTOKEN123?x=1")
	if strings.Contains(m, "SECRETTOKEN123") {
		t.Fatalf("токен виден: %s", m)
	}
}
