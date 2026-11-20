//go:build windows

package netfetch

import (
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PhysicalDNSServers возвращает IPv4-адреса DNS-серверов физического адаптера (того же, что выбирается для
// прямых подключений: работает, есть шлюз, не туннель и не наш Wintun). Это DNS провайдера или роутера:
// именно им должны разрешаться домены, которые идут напрямую (геозависимые сервисы, банки).
func PhysicalDNSServers() []string {
	var size uint32 = 15000
	var buf []byte
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, aa, &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
	}
	var best *windows.IpAdapterAddresses
	bestMetric := ^uint32(0)
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.FirstGatewayAddress == nil || aa.IfType == ifTypeLoop || aa.IfType == ifTypeTunnel {
			continue
		}
		name := strings.ToLower(windows.UTF16PtrToString(aa.FriendlyName) + " " + windows.UTF16PtrToString(aa.Description))
		if strings.Contains(name, tunNameMarker) || strings.Contains(name, "wintun") {
			continue
		}
		if aa.Ipv4Metric < bestMetric {
			best, bestMetric = aa, aa.Ipv4Metric
		}
	}
	if best == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for d := best.FirstDnsServerAddress; d != nil; d = d.Next {
		sa := d.Address.Sockaddr
		if sa == nil || sa.Addr.Family != syscall.AF_INET {
			continue
		}
		b := (*syscall.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr
		ip := [4]byte(b)
		s := itoa4(ip)
		if !seen[s] && ip[0] != 127 && ip[0] != 0 {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func itoa4(b [4]byte) string {
	const digits = "0123456789"
	var out []byte
	for i, v := range b {
		if i > 0 {
			out = append(out, '.')
		}
		if v >= 100 {
			out = append(out, digits[v/100])
		}
		if v >= 10 {
			out = append(out, digits[(v/10)%10])
		}
		out = append(out, digits[v%10])
	}
	return string(out)
}
