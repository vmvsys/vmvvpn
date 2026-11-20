//go:build windows

package netfetch

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipUnicastIf   = 31 // IP_UNICAST_IF и IPV6_UNICAST_IF
	ifTypeLoop    = 24
	ifTypeTunnel  = 131
	tunNameMarker = "vmvvpn"
)

// physicalIfIndex возвращает индекс физического адаптера с лучшим шлюзом по умолчанию
// (не наш Wintun, не петля, не туннели).
func physicalIfIndex() (uint32, bool) {
	var size uint32 = 15000
	var buf []byte
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER, 0, aa, &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return 0, false
		}
	}
	var best uint32
	bestMetric := ^uint32(0)
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.FirstGatewayAddress == nil {
			continue
		}
		if aa.IfType == ifTypeLoop || aa.IfType == ifTypeTunnel {
			continue
		}
		name := strings.ToLower(windows.UTF16PtrToString(aa.FriendlyName) + " " + windows.UTF16PtrToString(aa.Description))
		if strings.Contains(name, tunNameMarker) || strings.Contains(name, "wintun") {
			continue
		}
		if aa.Ipv4Metric < bestMetric && aa.IfIndex != 0 {
			best, bestMetric = aa.IfIndex, aa.Ipv4Metric
		}
	}
	return best, best != 0
}

// directDialer привязывает сокет к физическому адаптеру (IP_UNICAST_IF), как это делает сам Xray:
// запрос идёт мимо туннеля, даже если TUN поднят, но сломан.
func directDialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		idx, ok := physicalIfIndex()
		if !ok {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		}
		d := &net.Dialer{
			Timeout: 10 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				var serr error
				err := c.Control(func(fd uintptr) {
					if strings.HasSuffix(network, "6") {
						serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipUnicastIf, int(idx))
						return
					}
					var b [4]byte
					binary.BigEndian.PutUint32(b[:], idx) // для IPv4 индекс задаётся в сетевом порядке байт
					serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(binary.LittleEndian.Uint32(b[:])))
				})
				if err != nil {
					return err
				}
				return serr
			},
		}
		return d.DialContext(ctx, network, addr)
	}
}
