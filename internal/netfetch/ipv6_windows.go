//go:build windows

package netfetch

import (
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// HasGlobalIPv6 сообщает, есть ли у компьютера работающий выход в IPv6: физический адаптер с глобальным
// адресом (2000::/3) и маршрутом по умолчанию (шлюзом) IPv6. Если выхода нет, IPv6-трафик нельзя заводить
// в TUN: туннель «принимает» соединение, прямой путь по IPv6 не работает, и приложения зависают вместо
// того, чтобы сразу перейти на IPv4.
func HasGlobalIPv6() bool {
	var size uint32 = 15000
	var buf []byte
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET6, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER, 0, aa, &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return false
		}
	}
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.IfType == ifTypeLoop || aa.IfType == ifTypeTunnel {
			continue
		}
		name := strings.ToLower(windows.UTF16PtrToString(aa.FriendlyName) + " " + windows.UTF16PtrToString(aa.Description))
		if strings.Contains(name, tunNameMarker) || strings.Contains(name, "wintun") {
			continue
		}
		hasGateway := false
		for gw := aa.FirstGatewayAddress; gw != nil; gw = gw.Next {
			if sa := gw.Address.Sockaddr; sa != nil && sa.Addr.Family == syscall.AF_INET6 {
				hasGateway = true
			}
		}
		if !hasGateway {
			continue
		}
		for u := aa.FirstUnicastAddress; u != nil; u = u.Next {
			sa := u.Address.Sockaddr
			if sa == nil || sa.Addr.Family != syscall.AF_INET6 {
				continue
			}
			ip := (*syscall.RawSockaddrInet6)(unsafe.Pointer(sa)).Addr
			if ip[0]&0xE0 == 0x20 { // глобальный одноадресный адрес 2000::/3
				return true
			}
		}
	}
	return false
}
