package guard

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"vmvvpn/internal/netfetch"
	"vmvvpn/internal/sub"
)

type latencyCache struct {
	mu  sync.Mutex
	at  time.Time
	rtt map[string]time.Duration // ключ сервера → задержка (0 — не ответил)
}

const latencyTTL = 10 * time.Minute

// measure проверяет TCP-соединение с каждым сервером (параллельно, до 8 одновременно, таймаут 2 с).
// Время установки соединения — грубая, но честная оценка «какой сервер ближе и жив».
func measure(ctx context.Context, servers []sub.Server) map[string]time.Duration {
	out := make(map[string]time.Duration, len(servers))
	var mu sync.Mutex
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, s := range servers {
		s := s
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			start := time.Now()
			dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			c, err := netfetch.DialDirect(dctx, "tcp", net.JoinHostPort(s.Address, strconv.Itoa(s.Port)))
			cancel()
			rtt := time.Duration(0)
			if err == nil {
				rtt = time.Since(start)
				if rtt <= 0 {
					rtt = time.Microsecond
				}
				c.Close()
			}
			mu.Lock()
			out[s.Key()] = rtt
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// orderByLatency возвращает серверы в порядке возрастания задержки; не ответившие — в конце
// в исходном порядке подписки. Равные по доступности сохраняют порядок подписки (стабильная сортировка).
func orderByLatency(servers []sub.Server, rtt map[string]time.Duration) []sub.Server {
	out := append([]sub.Server(nil), servers...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := rtt[out[i].Key()], rtt[out[j].Key()]
		switch {
		case a == 0 && b == 0:
			return false
		case a == 0:
			return false
		case b == 0:
			return true
		}
		return a < b
	})
	return out
}

// autoOrder: в режиме «автоматически» переупорядочивает список по задержке; порядок держится 10 минут,
// чтобы ротация при сбоях шла по стабильному списку.
func (g *Guard) autoOrder(ctx context.Context, servers []sub.Server) []sub.Server {
	if len(servers) < 2 {
		return servers
	}
	g.lat.mu.Lock()
	fresh := time.Since(g.lat.at) < latencyTTL && g.lat.rtt != nil
	cached := g.lat.rtt
	g.lat.mu.Unlock()
	if !fresh {
		mctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		cached = measure(mctx, servers)
		cancel()
		g.lat.mu.Lock()
		g.lat.at, g.lat.rtt = time.Now(), cached
		g.lat.mu.Unlock()
		var parts string
		for _, s := range orderByLatency(servers, cached) {
			if r := cached[s.Key()]; r > 0 {
				parts += " " + s.Remark + "=" + r.Round(time.Millisecond).String()
			} else {
				parts += " " + s.Remark + "=нет"
			}
		}
		g.logf("задержка до серверов:%s", parts)
	}
	return orderByLatency(servers, cached)
}
