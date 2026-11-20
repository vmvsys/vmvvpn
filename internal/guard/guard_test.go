package guard

import (
	"context"
	"testing"

	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
)

func srvs(names ...string) []sub.Server {
	var out []sub.Server
	for i, n := range names {
		out = append(out, sub.Server{Remark: n, Address: n + ".example", Port: 443 + i, ID: "id"})
	}
	return out
}

func TestPickOrderAndRotation(t *testing.T) {
	s := srvs("DE-1", "NL-1", "NL-2", "US-1")
	if got := Pick(s, "", 0).Remark; got != "DE-1" {
		t.Fatalf("без предпочтений первый: %s", got)
	}
	if got := Pick(s, "nl", 0).Remark; got != "NL-1" {
		t.Fatalf("предпочтение nl: %s", got)
	}
	if got := Pick(s, "nl", 1).Remark; got != "NL-2" {
		t.Fatalf("ротация внутри предпочитаемых: %s", got)
	}
	if got := Pick(s, "nl", 2).Remark; got != "DE-1" {
		t.Fatalf("после предпочитаемых идут остальные: %s", got)
	}
	if got := Pick(s, "nl", 4).Remark; got != "NL-1" {
		t.Fatalf("круг замкнулся: %s", got)
	}
	if got := Pick(s, "zz", 1).Remark; got != "NL-1" {
		t.Fatalf("нет совпадений — обычный порядок: %s", got)
	}
	if got := Pick(s, "", -3).Remark; got != "DE-1" {
		t.Fatalf("отрицательный индекс: %s", got)
	}
}

func TestResolveHostLiteral(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.5": "203.0.113.5", "[2001:db8::2]": "2001:db8::2"} {
		got, err := ResolveHost(context.Background(), in, "")
		if err != nil || got != want {
			t.Errorf("%s → %q, %v", in, got, err)
		}
	}
}

func TestParamsFrom(t *testing.T) {
	s := settings.Default()
	s.IPv6 = "proxy"
	s.BlockQUIC = false
	p := ParamsFrom(s, srvs("a")[0], "1.2.3.4", nil)
	if p.IPv6Block || p.BlockQUIC || p.ConnectAddr != "1.2.3.4" || !p.BypassRU {
		t.Fatalf("%+v", p)
	}
	s.IPv6 = "block"
	if !ParamsFrom(s, srvs("a")[0], "", nil).IPv6Block {
		t.Fatal("ipv6=block должен давать IPv6Block")
	}
}

func TestNetSignatureStable(t *testing.T) {
	a, b := netSignature(), netSignature()
	if a != b {
		t.Fatalf("сигнатура нестабильна: %q vs %q", a, b)
	}
}

func TestPickExactBeatsSubstring(t *testing.T) {
	s := srvs("DE-1", "DE-10", "DE-1-fast")
	if got := Pick(s, "DE-1", 0).Remark; got != "DE-1" {
		t.Fatalf("точное имя должно быть первым: %s", got)
	}
	if got := Pick(s, "de-10", 0).Remark; got != "DE-10" {
		t.Fatalf("регистр не важен: %s", got)
	}
	if got := Pick(s, "DE-1", 1).Remark; got != "DE-10" {
		t.Fatalf("после точного — похожие: %s", got)
	}
}

func TestTail(t *testing.T) {
	if tail("  abc  ", 10) != "abc" {
		t.Fatal()
	}
	if got := tail("0123456789", 4); got != "…6789" {
		t.Fatalf("%q", got)
	}
}
