package guard

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"vmvvpn/internal/sub"
)

func TestOrderByLatency(t *testing.T) {
	// два «живых» сервера и один мёртвый порт
	l1, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l1.Close()
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l2.Close()
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	port := func(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }

	servers := []sub.Server{
		{Remark: "dead", Address: "127.0.0.1", Port: deadPort, ID: "1"},
		{Remark: "a", Address: "127.0.0.1", Port: port(l1), ID: "2"},
		{Remark: "b", Address: "127.0.0.1", Port: port(l2), ID: "3"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	rtt := measure(ctx, servers)
	if rtt[servers[0].Key()] != 0 {
		t.Errorf("мёртвый сервер должен иметь задержку 0, получено %v", rtt[servers[0].Key()])
	}
	ordered := orderByLatency(servers, rtt)
	if ordered[2].Remark != "dead" {
		t.Errorf("мёртвый сервер должен быть последним: %v", names(ordered))
	}
	// искусственные задержки: порядок строго по возрастанию, неответившие в конце
	fake := map[string]time.Duration{servers[0].Key(): 0, servers[1].Key(): 90 * time.Millisecond, servers[2].Key(): 20 * time.Millisecond}
	if got := names(orderByLatency(servers, fake)); got != "b,a,dead" {
		t.Errorf("порядок %s, ожидалось b,a,dead", got)
	}
	_ = strconv.Itoa
}

func names(s []sub.Server) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ","
		}
		out += x.Remark
	}
	return out
}
