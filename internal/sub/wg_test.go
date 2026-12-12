package sub

import (
	"encoding/base64"
	"strings"
	"testing"
)

func wgKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytesRepeat(b))
}

func bytesRepeat(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestParseWireGuardLink(t *testing.T) {
	priv, pub := wgKey(1), wgKey(2)
	link := "wireguard://" + priv + "@203.0.113.7:51820?publickey=" + pub + "&address=10.0.0.2/32&mtu=1420&keepalive=25#wg-sub"
	s, err := ParseWireGuard(link)
	if err != nil {
		t.Fatal(err)
	}
	if s.Protocol != "wireguard" || s.Address != "203.0.113.7" || s.Port != 51820 || s.Remark != "wg-sub" {
		t.Fatalf("server %+v", s)
	}
	if s.WG.PrivateKey != priv || s.WG.PublicKey != pub || s.WG.MTU != 1420 || s.WG.Keepalive != 25 {
		t.Fatalf("wg %+v", s.WG)
	}
	if len(s.WG.Addresses) != 1 || s.WG.Addresses[0] != "10.0.0.2/32" {
		t.Fatalf("address %v", s.WG.Addresses)
	}
	if !s.WG.Ordinary() {
		t.Fatal("plain wireguard link should use the Windows driver")
	}
}

func TestDecodeKeepsVLESSAndWireGuard(t *testing.T) {
	id := "11111111-2222-3333-4444-555555555555"
	vless := "vless://" + id + "@h.example:443?type=tcp&security=tls&sni=h.example#v"
	wg := "wireguard://" + wgKey(3) + "@203.0.113.8:51820?publickey=" + wgKey(4) + "&address=10.0.0.3/32#w"
	res, err := Decode([]byte(vless + "\nvmess://abc\n" + wg + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Servers) != 2 || res.Servers[0].Protocol == "wireguard" || res.Servers[1].Protocol != "wireguard" {
		t.Fatalf("servers %+v skipped %v", res.Servers, res.Skipped)
	}
	if len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0], "vmess") {
		t.Fatalf("skipped %v", res.Skipped)
	}
}

func TestParseWireGuardRejectsUnknownFinalMask(t *testing.T) {
	link := "wireguard://" + wgKey(1) + "@203.0.113.7:51820?publickey=" + wgKey(2) + "&address=10.0.0.2/32&fm=" +
		"%7B%22udp%22%3A%5B%7B%22type%22%3A%22not-a-mask%22%7D%5D%7D"
	if _, err := ParseWireGuard(link); err == nil {
		t.Fatal("unknown finalmask was accepted")
	}
}

func TestParseWireGuardKeepsKnownFinalMask(t *testing.T) {
	fm := "%7B%22udp%22%3A%5B%7B%22type%22%3A%22salamander%22%2C%22settings%22%3A%7B%22password%22%3A%22pw%22%7D%7D%5D%7D"
	link := "wireguard://" + wgKey(1) + "@203.0.113.7:51820?publickey=" + wgKey(2) + "&address=10.0.0.2/32&fm=" + fm
	s, err := ParseWireGuard(link)
	if err != nil {
		t.Fatal(err)
	}
	if s.WG.Ordinary() {
		t.Fatal("finalmask is not ordinary WireGuard")
	}
	udp, _ := s.WG.FinalMask["udp"].([]any)
	if len(udp) != 1 {
		t.Fatalf("fm %+v", s.WG.FinalMask)
	}
}

func TestParseAmneziaDefaultIsOrdinary(t *testing.T) {
	conf := "[Interface]\nPrivateKey = " + wgKey(1) + "\nAddress = 10.0.0.2/32\nMTU = 1420\nJc = 0\nJmin = 0\nJmax = 0\nS1 = 0\nS2 = 0\nS3 = 0\nS4 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\n# wg-sub\n[Peer]\nPublicKey = " + wgKey(2) + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 203.0.113.7:51820\n"
	link := "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(conf))
	s, err := ParseAmneziaWG(link)
	if err != nil {
		t.Fatal(err)
	}
	if s.Protocol != "amneziawg" || s.Address != "203.0.113.7" || s.Port != 51820 || s.Remark != "wg-sub" {
		t.Fatalf("%+v", s)
	}
	if !s.WG.Ordinary() {
		t.Fatal("default H1-H4 and zero junk are ordinary WireGuard message types")
	}
}

func TestParseAmneziaJunkIsNotOrdinary(t *testing.T) {
	conf := "[Interface]\nPrivateKey = " + wgKey(1) + "\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 50\nJmax = 1000\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\n[Peer]\nPublicKey = " + wgKey(2) + "\nEndpoint = 203.0.113.7:51820\n"
	s, err := ParseAmneziaWG("vpn://" + base64.RawURLEncoding.EncodeToString([]byte(conf)))
	if err != nil {
		t.Fatal(err)
	}
	if s.WG.Ordinary() || s.WG.Amnezia.Jc != 4 {
		t.Fatalf("amnezia %+v ordinary %v", s.WG.Amnezia, s.WG.Ordinary())
	}
}
