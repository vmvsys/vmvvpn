package guard

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"vmvvpn/internal/netfetch"
)

// probeURLs — адреса проверки туннеля по TCP. Достаточно ответа от любого.
// fallbackProbeURLs — запасные адреса: туннель считается живым, если ответил любой из них.
var fallbackProbeURLs = []string{"http://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204"}

func probeURLs(primary string) []string {
	urls := []string{primary}
	for _, u := range fallbackProbeURLs {
		if u != primary {
			urls = append(urls, u)
		}
	}
	return urls
}

// probeAny возвращает true, если через туннель получен любой HTTP-ответ хотя бы с одного адреса.
func probeAny(ctx context.Context, primary string) bool {
	for _, u := range probeURLs(primary) {
		if probe(ctx, u) {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
	}
	return false
}

// probe возвращает true, если получен любой HTTP-ответ.
func probe(ctx context.Context, url string) bool {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSHandshakeTimeout: 6 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// StunBinding отправляет STUN Binding Request (RFC 5389) по UDP и возвращает внешний адрес,
// каким его видит сервер. Успех значит, что UDP через туннель проходит в обе стороны.
func StunBinding(ctx context.Context, server string) (net.IP, error) {
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:], 0x0001) // Binding Request
	binary.BigEndian.PutUint32(req[4:], 0x2112A442)
	if _, err := rand.Read(req[8:20]); err != nil {
		return nil, err
	}
	for try := 0; try < 2; try++ { // UDP может потеряться: одна повторная отправка
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		buf := make([]byte, 1024)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		if ip, perr := parseStun(buf[:n], req[8:20]); perr == nil {
			return ip, nil
		}
	}
	return nil, errors.New("нет ответа STUN по UDP")
}

func parseStun(b, txid []byte) (net.IP, error) {
	if len(b) < 20 || binary.BigEndian.Uint16(b[0:]) != 0x0101 || binary.BigEndian.Uint32(b[4:]) != 0x2112A442 {
		return nil, errors.New("не ответ STUN")
	}
	for i := range txid {
		if b[8+i] != txid[i] {
			return nil, errors.New("чужой идентификатор транзакции")
		}
	}
	body := b[20:]
	for len(body) >= 4 {
		typ := binary.BigEndian.Uint16(body[0:])
		l := int(binary.BigEndian.Uint16(body[2:]))
		if 4+l > len(body) {
			break
		}
		val := body[4 : 4+l]
		switch typ {
		case 0x0020: // XOR-MAPPED-ADDRESS
			if len(val) >= 8 && val[1] == 0x01 {
				cookie := []byte{0x21, 0x12, 0xA4, 0x42}
				return net.IPv4(val[4]^cookie[0], val[5]^cookie[1], val[6]^cookie[2], val[7]^cookie[3]), nil
			}
		case 0x0001: // MAPPED-ADDRESS
			if len(val) >= 8 && val[1] == 0x01 {
				return net.IPv4(val[4], val[5], val[6], val[7]), nil
			}
		}
		adv := 4 + ((l + 3) &^ 3) // атрибуты выровнены по 4 байта
		if adv > len(body) {
			break
		}
		body = body[adv:]
	}
	return nil, errors.New("в ответе STUN нет адреса")
}

// StunServers — публичные STUN-серверы для проверки UDP.
var StunServers = []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"}

// udpCheck пробует STUN на нескольких серверах; true — хотя бы один ответил.
func udpCheck(ctx context.Context) (net.IP, bool) {
	for _, s := range StunServers {
		if ip, err := StunBinding(ctx, s); err == nil {
			return ip, true
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, false
}

// ExitIPURLs — сервисы, которые возвращают внешний IP обычным текстом (запасной путь, если UDP/STUN не прошёл).
var ExitIPURLs = []string{"https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"}

// exitIPHTTP узнаёт внешний адрес по HTTPS (трафик идёт обычным путём, то есть через туннель, как и у приложений).
func exitIPHTTP(ctx context.Context) (net.IP, bool) {
	for _, u := range ExitIPURLs {
		rctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		req, err := http.NewRequestWithContext(rctx, "GET", u, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "VMVVPN/1.0")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
			resp.Body.Close()
			if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil && resp.StatusCode == 200 {
				cancel()
				return ip, true
			}
		}
		cancel()
		if ctx.Err() != nil {
			break
		}
	}
	return nil, false
}

// pingServer измеряет время установки TCP-соединения с VPN-сервером в обход туннеля (лучшее из трёх попыток).
func pingServer(ctx context.Context, addr string) (time.Duration, bool) {
	best := time.Duration(0)
	for i := 0; i < 3; i++ {
		start := time.Now()
		dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		c, err := netfetch.DialDirect(dctx, "tcp", addr)
		cancel()
		if err == nil {
			rtt := time.Since(start)
			c.Close()
			if best == 0 || rtt < best {
				best = rtt
			}
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if best == 0 {
		return 0, false
	}
	if best < time.Millisecond {
		best = time.Millisecond
	}
	return best, true
}
