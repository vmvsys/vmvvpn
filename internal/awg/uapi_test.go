package awg

import (
	"encoding/base64"
	"strings"
	"testing"

	"vmvvpn/internal/sub"
)

func TestUAPIWritesAmneziaFields(t *testing.T) {
	s := sub.Server{
		Protocol: "amneziawg",
		Address:  "203.0.113.7",
		Port:     51820,
		WG: &sub.WireGuard{
			PrivateKey: base64.StdEncoding.EncodeToString(bytesOf(1)),
			PublicKey:  base64.StdEncoding.EncodeToString(bytesOf(2)),
			Keepalive:  25,
			AllowedIPs: []string{"0.0.0.0/0"},
			Amnezia: &sub.AmneziaWG{
				Jc: 4, Jmin: 50, Jmax: 1000,
				H1: "111", H2: "2", H3: "3", H4: "4",
				I1:                  "<b 0x80>",
				HeaderProtectionKey: base64.StdEncoding.EncodeToString(bytesOf(3)),
			},
		},
	}
	text, err := UAPI(s, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"jc=4\n", "jmin=50\n", "jmax=1000\n",
		"h1=111\n", "h2=2\n", "i1=<b 0x80>\n",
		"endpoint=203.0.113.7:51820\n",
		"persistent_keepalive_interval=25\n",
		"allowed_ip=0.0.0.0/0\n",
		"replace_peers=true\n",
		"header_protection_key=" + strings.Repeat("03", 32) + "\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in\n%s", want, text)
		}
	}
}

func TestUAPIRejectsFinalMask(t *testing.T) {
	s := sub.Server{
		Protocol: "wireguard",
		Address:  "203.0.113.7",
		Port:     51820,
		WG: &sub.WireGuard{
			PrivateKey: base64.StdEncoding.EncodeToString(bytesOf(1)),
			PublicKey:  base64.StdEncoding.EncodeToString(bytesOf(2)),
			AllowedIPs: []string{"0.0.0.0/0"},
			FinalMask:  map[string]any{"udp": []any{map[string]any{"type": "salamander"}}},
			Amnezia:    &sub.AmneziaWG{Jc: 4},
		},
	}
	if _, err := UAPI(s, false); err != ErrFinalMask {
		t.Fatalf("err %v", err)
	}
}

func bytesOf(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}
