package guard

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// fakeStun — минимальный STUN-сервер для проверки клиента.
func fakeStun(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 20 || binary.BigEndian.Uint16(buf) != 0x0001 {
				continue
			}
			ua := addr.(*net.UDPAddr)
			resp := make([]byte, 32)
			binary.BigEndian.PutUint16(resp[0:], 0x0101)
			binary.BigEndian.PutUint16(resp[2:], 12)
			copy(resp[4:], buf[4:20]) // cookie + transaction id
			binary.BigEndian.PutUint16(resp[20:], 0x0020)
			binary.BigEndian.PutUint16(resp[22:], 8)
			resp[25] = 0x01
			binary.BigEndian.PutUint16(resp[26:], uint16(ua.Port)^0x2112)
			ip4 := ua.IP.To4()
			cookie := []byte{0x21, 0x12, 0xA4, 0x42}
			for i := 0; i < 4; i++ {
				resp[28+i] = ip4[i] ^ cookie[i]
			}
			pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestStunBinding(t *testing.T) {
	addr := fakeStun(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ip, err := StunBinding(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	if !ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("внешний адрес %v, ожидался 127.0.0.1", ip)
	}
}

func TestStunBindingNoAnswer(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0") // слушает, но молчит
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := StunBinding(ctx, pc.LocalAddr().String()); err == nil {
		t.Fatal("ожидалась ошибка при молчащем сервере")
	}
}
