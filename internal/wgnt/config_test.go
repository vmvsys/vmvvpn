package wgnt

import (
	"encoding/base64"
	"encoding/binary"
	"testing"

	"vmvvpn/internal/sub"
)

func TestConfigurationMatchesWireGuardNTLayout(t *testing.T) {
	priv := base64.StdEncoding.EncodeToString(bytesOf(1))
	pub := base64.StdEncoding.EncodeToString(bytesOf(2))
	s := sub.Server{
		Protocol: "wireguard",
		Address:  "203.0.113.7",
		Port:     51820,
		WG: &sub.WireGuard{
			PrivateKey: priv,
			PublicKey:  pub,
			Keepalive:  25,
			AllowedIPs: []string{"0.0.0.0/0"},
		},
	}
	buf, err := Configuration(s, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(buf) != ifaceSize+peerSize+allowedIPSize {
		t.Fatalf("len %d", len(buf))
	}
	if binary.LittleEndian.Uint32(buf[0:4]) != flagIfacePrivate|flagIfaceReplace {
		t.Fatalf("interface flags %x", buf[0:4])
	}
	if buf[6] != 1 || buf[37] != 1 {
		t.Fatal("private key was not placed at offset 6")
	}
	peer := buf[ifaceSize:]
	flags := binary.LittleEndian.Uint32(peer[0:4])
	if flags&flagPeerPublic == 0 || flags&flagPeerEndpoint == 0 || flags&flagPeerKeepalive == 0 {
		t.Fatalf("peer flags %x", flags)
	}
	if peer[8] != 2 {
		t.Fatal("public key was not placed at peer offset 8")
	}
	if binary.LittleEndian.Uint16(peer[72:74]) != 25 {
		t.Fatal("keepalive")
	}
	if binary.LittleEndian.Uint16(peer[76:78]) != afINET {
		t.Fatal("endpoint family")
	}
	if binary.BigEndian.Uint16(peer[78:80]) != 51820 {
		t.Fatal("endpoint port")
	}
	if peer[80] != 203 || peer[81] != 0 || peer[82] != 113 || peer[83] != 7 {
		t.Fatalf("endpoint address %v", peer[80:84])
	}
	ip := peer[peerSize:]
	if ip[0] != 0 || ip[18] != 0 || binary.LittleEndian.Uint16(ip[16:18]) != afINET {
		t.Fatalf("allowed ip %v", ip[:24])
	}
}

func TestConfigurationRejectsFinalMask(t *testing.T) {
	s := sub.Server{
		Protocol: "wireguard",
		Address:  "203.0.113.7",
		Port:     51820,
		WG: &sub.WireGuard{
			PrivateKey: base64.StdEncoding.EncodeToString(bytesOf(1)),
			PublicKey:  base64.StdEncoding.EncodeToString(bytesOf(2)),
			AllowedIPs: []string{"0.0.0.0/0"},
			FinalMask:  map[string]any{"udp": []any{map[string]any{"type": "salamander"}}},
		},
	}
	if _, err := Configuration(s, false); err != ErrNotOrdinary {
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
