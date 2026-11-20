package xcfg

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vmvvpn/internal/sub"
	"vmvvpn/internal/testx"
)

// Сквозная проверка UDP: клиент Xray (outbound собирает наш генератор) → VLESS → сервер Xray → UDP-сервисы.
// Это настоящий Xray, но без TUN (на Mac без прав администратора TUN недоступен): вход SOCKS5 UDP ASSOCIATE
// отправляет те же UDP-датаграммы в тот же VLESS-outbound, что и TUN-вход.

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// udpService: DNS-ответчик (A-запись 192.0.2.55), STUN-сервер и эхо — на одном порту по виду пакета.
func udpService(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			p := append([]byte(nil), buf[:n]...)
			switch {
			case n >= 20 && binary.BigEndian.Uint16(p) == 0x0001 && binary.BigEndian.Uint32(p[4:]) == 0x2112A442:
				ua := addr.(*net.UDPAddr)
				resp := make([]byte, 32)
				binary.BigEndian.PutUint16(resp[0:], 0x0101)
				binary.BigEndian.PutUint16(resp[2:], 12)
				copy(resp[4:], p[4:20])
				binary.BigEndian.PutUint16(resp[20:], 0x0020)
				binary.BigEndian.PutUint16(resp[22:], 8)
				resp[25] = 1
				binary.BigEndian.PutUint16(resp[26:], uint16(ua.Port)^0x2112)
				ip := ua.IP.To4()
				for i, c := range []byte{0x21, 0x12, 0xA4, 0x42} {
					resp[28+i] = ip[i] ^ c
				}
				pc.WriteTo(resp, addr)
			case n >= 12 && p[2]&0x80 == 0 && binary.BigEndian.Uint16(p[4:]) == 1: // DNS-запрос
				resp := append([]byte(nil), p...)
				resp[2], resp[3] = 0x81, 0x80
				resp[7] = 1 // ANCOUNT
				resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 55)
				pc.WriteTo(resp, addr)
			default: // эхо
				pc.WriteTo(p, addr)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func socksUDPExchange(t *testing.T, socks string, target *net.UDPAddr, payload []byte) []byte {
	t.Helper()
	tcp, err := net.DialTimeout("tcp", socks, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Ассоциация и сокет живут до конца подтеста: иначе ОС выдаёт следующему обмену тот же локальный порт,
	// а Xray ещё держит сессию с этим адресом источника от закрытой ассоциации (артефакт теста, не продукта).
	t.Cleanup(func() { tcp.Close() })
	tcp.SetDeadline(time.Now().Add(15 * time.Second))
	tcp.Write([]byte{5, 1, 0})
	hello := make([]byte, 2)
	if _, err := io.ReadFull(tcp, hello); err != nil || hello[0] != 5 {
		t.Fatalf("SOCKS приветствие: %v %v", hello, err)
	}
	tcp.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(tcp, rep); err != nil || rep[1] != 0 {
		t.Fatalf("UDP ASSOCIATE отклонён: %v %v", rep, err)
	}
	bnd := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
	if bnd.IP.IsUnspecified() {
		bnd.IP = net.IPv4(127, 0, 0, 1)
	}
	udp, err := net.DialUDP("udp", nil, bnd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	pkt := []byte{0, 0, 0, 1}
	pkt = append(pkt, target.IP.To4()...)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(target.Port))
	pkt = append(pkt, payload...)

	buf := make([]byte, 8192)
	for try := 0; try < 4; try++ { // UDP не гарантирует доставку: пара повторов допустима, но не потеря всего
		udp.Write(pkt)
		udp.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := udp.Read(buf)
		if err == nil && n > 10 {
			return append([]byte(nil), buf[10:n]...)
		}
	}
	t.Fatalf("ответ UDP через туннель не получен")
	return nil
}

func dnsQuery(id uint16) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range []string{"example", "com"} {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func stunRequest() []byte {
	r := make([]byte, 20)
	binary.BigEndian.PutUint16(r[0:], 1)
	binary.BigEndian.PutUint32(r[4:], 0x2112A442)
	rand.Read(r[8:])
	return r
}

type xrayProc struct {
	cmd *exec.Cmd
	out *bytes.Buffer
}

func startXray(t *testing.T, name string, cfg any, waitPort int) {
	t.Helper()
	bin, assets := testx.Xray(t)
	data, _ := json.MarshalIndent(cfg, "", " ")
	path := filepath.Join(t.TempDir(), name+".json")
	os.WriteFile(path, data, 0o600)
	var out bytes.Buffer
	cmd := exec.Command(bin, "run", "-c", path)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assets)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("--- %s ---\n%s\n%s", name, data, out.String())
		}
	})
	if waitPort == 0 {
		time.Sleep(700 * time.Millisecond) // вход только UDP: порт по TCP не проверить
		return
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", waitPort), 200*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s не начал слушать порт %d:\n%s", name, waitPort, out.String())
}

// tlsDest — «сайт-прикрытие» для Reality: TLS 1.3 + h2 с самоподписанным сертификатом.
func tlsDest(t *testing.T) int {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost.test"}, DNSNames: []string{"localhost.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(io.Discard, c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func x25519(t *testing.T) (priv, pub string) {
	t.Helper()
	bin, _ := testx.Xray(t)
	out, err := exec.Command(bin, "x25519").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "PrivateKey:") {
			priv = strings.TrimSpace(strings.TrimPrefix(l, "PrivateKey:"))
		}
		if strings.Contains(l, "PublicKey") {
			pub = strings.TrimSpace(l[strings.LastIndex(l, ":")+1:])
		}
	}
	if priv == "" || pub == "" {
		t.Fatalf("не разобран вывод xray x25519: %s", out)
	}
	return
}

type udpCase struct {
	name     string
	link     string // ссылка vless:// (порт подставляется), security none или reality
	udpMode  string
	reality  bool
	serverNw string // network на сервере
}

func TestUDPThroughVLESSTunnel(t *testing.T) {
	testx.Xray(t)
	svc := udpService(t)
	const uid = "11111111-2222-3333-4444-555555555555"

	cases := []udpCase{
		{name: "raw-none-native", link: "type=tcp&security=none", serverNw: "raw"},
		{name: "raw-none-xudp", link: "type=tcp&security=none", udpMode: "xudp", serverNw: "raw"},
		{name: "xhttp-auto", link: "type=xhttp&security=none&path=%2Fx&mode=auto", serverNw: "xhttp"},
		{name: "xhttp-packet-up", link: "type=xhttp&security=none&path=%2Fx&mode=packet-up", serverNw: "xhttp"},
		{name: "xhttp-stream-up", link: "type=xhttp&security=none&path=%2Fx&mode=stream-up", serverNw: "xhttp"},
		{name: "xhttp-stream-one", link: "type=xhttp&security=none&path=%2Fx&mode=stream-one", serverNw: "xhttp"},
		{name: "xhttp-auto-xudp", link: "type=xhttp&security=none&path=%2Fx&mode=auto", udpMode: "xudp", serverNw: "xhttp"},
		{name: "reality-raw-vision", link: "type=tcp&security=reality&flow=xtls-rprx-vision", reality: true, serverNw: "raw"},
		{name: "reality-xhttp", link: "type=xhttp&security=reality&path=%2Fx&mode=auto", reality: true, serverNw: "xhttp"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			sport := freePort(t)
			stream := map[string]any{"network": c.serverNw, "security": "none"}
			params := c.link
			if c.serverNw == "xhttp" {
				stream["xhttpSettings"] = map[string]any{"path": "/x", "mode": "auto"}
			}
			if c.reality {
				priv, pub := x25519(t)
				dest := tlsDest(t)
				stream["security"] = "reality"
				stream["realitySettings"] = map[string]any{"show": false, "dest": fmt.Sprintf("127.0.0.1:%d", dest), "xver": 0,
					"serverNames": []string{"localhost.test"}, "privateKey": priv, "shortIds": []string{"ab12"}}
				params += fmt.Sprintf("&pbk=%s&sid=ab12&sni=localhost.test&fp=chrome", pub)
			}
			client := map[string]any{"id": uid}
			if strings.Contains(c.link, "flow=") {
				client["flow"] = "xtls-rprx-vision"
			}
			startXray(t, "server", map[string]any{
				"log":      map[string]any{"loglevel": "warning"},
				"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": sport, "protocol": "vless", "settings": map[string]any{"clients": []any{client}, "decryption": "none"}, "streamSettings": stream}},
				// у серверных входов Xray 26 freedom по умолчанию блокирует частные адреса; для теста разрешаем loopback
				"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct",
					"settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}},
			}, sport)

			srv, err := sub.ParseLink(fmt.Sprintf("vless://%s@127.0.0.1:%d?%s#%s", uid, sport, params, c.name))
			if err != nil {
				t.Fatal(err)
			}
			out, err := Outbound(Params{Server: srv, UDPMode: c.udpMode})
			if err != nil {
				t.Fatal(err)
			}
			cport := freePort(t)
			startXray(t, "client", map[string]any{
				"log": map[string]any{"loglevel": "warning"},
				"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": cport, "protocol": "socks",
					"settings": map[string]any{"udp": true, "ip": "127.0.0.1", "auth": "noauth"}}},
				"outbounds": []any{out},
			}, cport)
			socks := fmt.Sprintf("127.0.0.1:%d", cport)

			// 1. DNS-запрос по UDP
			resp := socksUDPExchange(t, socks, svc, dnsQuery(0xBEEF))
			if len(resp) < 16 || resp[0] != 0xBE || resp[1] != 0xEF || !bytes.HasSuffix(resp, []byte{192, 0, 2, 55}) {
				t.Fatalf("DNS через туннель: неверный ответ % x", resp)
			}
			// 2. STUN Binding: сервер видит наш адрес и возвращает его
			req := stunRequest()
			sr := socksUDPExchange(t, socks, svc, req)
			if len(sr) < 32 || binary.BigEndian.Uint16(sr) != 0x0101 || !bytes.Equal(sr[8:20], req[8:20]) {
				t.Fatalf("STUN через туннель: неверный ответ % x", sr)
			}
			// 3. крупная датаграмма (близкая к MTU) возвращается целиком
			big := bytes.Repeat([]byte{0xA5}, 1200)
			big[0], big[1] = 0xFF, 0xFF // не похоже ни на DNS, ни на STUN: сервис ответит эхом
			big[2] = 0xFF
			if echo := socksUDPExchange(t, socks, svc, big); !bytes.Equal(echo, big) {
				t.Fatalf("эхо 1200 байт: получено %d байт", len(echo))
			}
			_ = context.Background
		})
	}
}
