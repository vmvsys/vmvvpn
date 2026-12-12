//go:build windows

package awg

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
	"golang.org/x/sys/windows"

	"vmvvpn/internal/sub"
)

// Tunnel is the official AmneziaWG Windows tunnel: Wintun, IpcSet, then the
// address, route, and socket binding from amneziawg-windows.
type Tunnel struct {
	dev       *device.Device
	callbacks []winipcfg.ChangeCallback
}

// Start follows amneziawg-windows tunnel/service.go: CreateTUN, IpcSet, Up,
// then the interface watcher from tunnel/addressconfig.go and tunnel/defaultroutemonitor.go.
func Start(s sub.Server, blockIPv6 bool) (*Tunnel, error) {
	uapi, err := UAPI(s, blockIPv6)
	if err != nil {
		return nil, err
	}
	mtu := 0
	if s.WG != nil && s.WG.MTU > 0 {
		mtu = s.WG.MTU
	}
	tunDev, err := tun.CreateTUN("VMVVPN", mtu)
	if err != nil {
		return nil, fmt.Errorf("Wintun: %w", err)
	}
	native, ok := tunDev.(*tun.NativeTun)
	if !ok {
		tunDev.Close()
		return nil, fmt.Errorf("Wintun adapter has no LUID")
	}
	bind := conn.NewDefaultBind()
	logger := device.NewLogger(device.LogLevelError, "VMVVPN")
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("AmneziaWG Up: %w", err)
	}
	if err := configureFamilies(native, s, blockIPv6); err != nil {
		dev.Close()
		return nil, err
	}
	binder, ok := bind.(conn.BindSocketToInterface)
	if !ok {
		dev.Close()
		return nil, fmt.Errorf("AmneziaWG bind cannot bind the handshake socket")
	}
	var callbacks []winipcfg.ChangeCallback
	families := []winipcfg.AddressFamily{windows.AF_INET}
	if !blockIPv6 {
		families = append(families, windows.AF_INET6)
	}
	autoMTU := mtu == 0
	for _, family := range families {
		got, err := monitorDefaultRoutes(family, binder, autoMTU, hasDefaultRoute(family, s), native)
		if err != nil {
			for _, cb := range callbacks {
				cb.Unregister()
			}
			dev.Close()
			return nil, err
		}
		callbacks = append(callbacks, got...)
	}
	return &Tunnel{dev: dev, callbacks: callbacks}, nil
}

// Close stops the device and the route monitor.
func (t *Tunnel) Close() {
	if t == nil {
		return
	}
	for _, cb := range t.callbacks {
		cb.Unregister()
	}
	t.callbacks = nil
	if t.dev != nil {
		t.dev.Down()
		t.dev.Close()
		t.dev = nil
	}
}

func configureFamilies(tunDev *tun.NativeTun, s sub.Server, blockIPv6 bool) error {
	if err := configureInterface(windows.AF_INET, tunDev, s, blockIPv6); err != nil {
		return err
	}
	if blockIPv6 {
		return nil
	}
	return configureInterface(windows.AF_INET6, tunDev, s, blockIPv6)
}

func configureInterface(family winipcfg.AddressFamily, tunDev *tun.NativeTun, s sub.Server, blockIPv6 bool) error {
	luid := winipcfg.LUID(tunDev.LUID())
	addresses, haveV4, haveV6, err := interfaceNets(s, blockIPv6)
	if err != nil {
		return err
	}
	var familyAddresses []net.IPNet
	for _, addr := range addresses {
		if addr.IP.To4() != nil && family == windows.AF_INET {
			familyAddresses = append(familyAddresses, addr)
		}
		if addr.IP.To4() == nil && family == windows.AF_INET6 {
			familyAddresses = append(familyAddresses, addr)
		}
	}
	routes, foundDefault4, foundDefault6 := allowedRoutes(s, haveV4, haveV6, blockIPv6)
	err = luid.SetIPAddressesForFamily(family, familyAddresses)
	if err == windows.ERROR_OBJECT_ALREADY_EXISTS {
		cleanupAddressesOnDisconnectedInterfaces(family, familyAddresses)
		err = luid.SetIPAddressesForFamily(family, familyAddresses)
	}
	if err != nil {
		return fmt.Errorf("SetIPAddressesForFamily: %w", err)
	}
	dedup := dedupeRoutes(routes)
	if err := luid.SetRoutesForFamily(family, dedup); err != nil {
		return fmt.Errorf("SetRoutesForFamily: %w", err)
	}
	ipif, err := luid.IPInterface(family)
	if err != nil {
		return err
	}
	if s.WG != nil && s.WG.MTU > 0 {
		ipif.NLMTU = uint32(s.WG.MTU)
		tunDev.ForceMTU(int(ipif.NLMTU))
	}
	if family == windows.AF_INET && foundDefault4 {
		ipif.UseAutomaticMetric = false
		ipif.Metric = 0
	}
	if family == windows.AF_INET6 {
		if foundDefault6 {
			ipif.UseAutomaticMetric = false
			ipif.Metric = 0
		}
		ipif.DadTransmits = 0
		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	}
	if err := ipif.Set(); err != nil {
		return err
	}
	return luid.SetDNS(family, dnsForFamily(s, family), nil)
}

func interfaceNets(s sub.Server, blockIPv6 bool) (out []net.IPNet, haveV4, haveV6 bool, err error) {
	if s.WG == nil {
		return nil, false, false, nil
	}
	for _, cidr := range s.WG.Addresses {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, false, false, err
		}
		if blockIPv6 && p.Addr().Is6() {
			continue
		}
		n := prefixNet(p)
		out = append(out, n)
		if p.Addr().Is4() {
			haveV4 = true
		} else {
			haveV6 = true
		}
	}
	return out, haveV4, haveV6, nil
}

func allowedRoutes(s sub.Server, haveV4, haveV6, blockIPv6 bool) ([]winipcfg.RouteData, bool, bool) {
	var routes []winipcfg.RouteData
	var foundDefault4, foundDefault6 bool
	if s.WG == nil {
		return nil, false, false
	}
	for _, cidr := range s.WG.AllowedIPs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		p = p.Masked()
		if blockIPv6 && p.Addr().Is6() {
			continue
		}
		if p.Addr().Is4() && !haveV4 {
			continue
		}
		if p.Addr().Is6() && !haveV6 {
			continue
		}
		route := winipcfg.RouteData{Destination: prefixNet(p), Metric: 0}
		if p.Addr().Is4() {
			if p.Bits() == 0 {
				foundDefault4 = true
			}
			route.NextHop = net.IPv4zero
		} else {
			if p.Bits() == 0 {
				foundDefault6 = true
			}
			route.NextHop = net.IPv6zero
		}
		routes = append(routes, route)
	}
	return routes, foundDefault4, foundDefault6
}

func prefixNet(p netip.Prefix) net.IPNet {
	p = p.Masked()
	if p.Addr().Is4() {
		ip := p.Addr().As4()
		return net.IPNet{IP: net.IPv4(ip[0], ip[1], ip[2], ip[3]), Mask: net.CIDRMask(p.Bits(), 32)}
	}
	ip := p.Addr().As16()
	return net.IPNet{IP: append(net.IP(nil), ip[:]...), Mask: net.CIDRMask(p.Bits(), 128)}
}

func dnsForFamily(s sub.Server, family winipcfg.AddressFamily) []net.IP {
	if s.WG == nil {
		return nil
	}
	var out []net.IP
	for _, raw := range s.WG.DNS {
		ip := net.ParseIP(raw)
		if ip == nil {
			continue
		}
		if ip.To4() != nil && family == windows.AF_INET {
			out = append(out, ip)
		}
		if ip.To4() == nil && family == windows.AF_INET6 {
			out = append(out, ip)
		}
	}
	return out
}

func dedupeRoutes(routes []winipcfg.RouteData) []*winipcfg.RouteData {
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Metric != routes[j].Metric {
			return routes[i].Metric < routes[j].Metric
		}
		if c := bytes.Compare(routes[i].NextHop, routes[j].NextHop); c != 0 {
			return c < 0
		}
		if c := bytes.Compare(routes[i].Destination.IP, routes[j].Destination.IP); c != 0 {
			return c < 0
		}
		if c := bytes.Compare(routes[i].Destination.Mask, routes[j].Destination.Mask); c != 0 {
			return c < 0
		}
		return false
	})
	out := make([]*winipcfg.RouteData, 0, len(routes))
	for i := range routes {
		if i > 0 && routes[i].Metric == routes[i-1].Metric &&
			bytes.Equal(routes[i].NextHop, routes[i-1].NextHop) &&
			bytes.Equal(routes[i].Destination.IP, routes[i-1].Destination.IP) &&
			bytes.Equal(routes[i].Destination.Mask, routes[i-1].Destination.Mask) {
			continue
		}
		out = append(out, &routes[i])
	}
	return out
}

func cleanupAddressesOnDisconnectedInterfaces(family winipcfg.AddressFamily, addresses []net.IPNet) {
	if len(addresses) == 0 {
		return
	}
	included := func(a net.IPNet) bool {
		for _, addr := range addresses {
			ip := addr.IP
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
			}
			mA, _ := addr.Mask.Size()
			mB, _ := a.Mask.Size()
			if bytes.Equal(ip, a.IP) && mA == mB {
				return true
			}
		}
		return false
	}
	ifaces, err := winipcfg.GetAdaptersAddresses(family, winipcfg.GAAFlagDefault)
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if iface.OperStatus == winipcfg.IfOperStatusUp {
			continue
		}
		for address := iface.FirstUnicastAddress; address != nil; address = address.Next {
			ip := address.Address.IP()
			ipnet := net.IPNet{IP: ip, Mask: net.CIDRMask(int(address.OnLinkPrefixLength), 8*len(ip))}
			if included(ipnet) {
				iface.LUID.DeleteIPAddress(ipnet)
			}
		}
	}
}

func hasDefaultRoute(family winipcfg.AddressFamily, s sub.Server) bool {
	if s.WG == nil {
		return false
	}
	for _, cidr := range s.WG.AllowedIPs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || p.Bits() != 0 {
			continue
		}
		if family == windows.AF_INET && p.Addr().Is4() {
			return true
		}
		if family == windows.AF_INET6 && p.Addr().Is6() {
			return true
		}
	}
	return false
}

func bindSocketRoute(family winipcfg.AddressFamily, binder conn.BindSocketToInterface, ourLUID winipcfg.LUID, lastLUID *winipcfg.LUID, lastIndex *uint32, blackholeWhenLoop bool) error {
	table, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return err
	}
	lowest := ^uint32(0)
	index := uint32(0)
	luid := winipcfg.LUID(0)
	for i := range table {
		if table[i].DestinationPrefix.PrefixLength != 0 || table[i].InterfaceLUID == ourLUID {
			continue
		}
		ifrow, err := table[i].InterfaceLUID.Interface()
		if err != nil || ifrow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		iface, err := table[i].InterfaceLUID.IPInterface(family)
		if err != nil {
			continue
		}
		if table[i].Metric+iface.Metric < lowest {
			lowest = table[i].Metric + iface.Metric
			index = table[i].InterfaceIndex
			luid = table[i].InterfaceLUID
		}
	}
	if luid == *lastLUID && index == *lastIndex {
		return nil
	}
	*lastLUID = luid
	*lastIndex = index
	blackhole := blackholeWhenLoop && index == 0
	if family == windows.AF_INET {
		return binder.BindSocketToInterface4(index, blackhole)
	}
	if family == windows.AF_INET6 {
		return binder.BindSocketToInterface6(index, blackhole)
	}
	return nil
}

func monitorDefaultRoutes(family winipcfg.AddressFamily, binder conn.BindSocketToInterface, autoMTU bool, blackholeWhenLoop bool, tunDev *tun.NativeTun) ([]winipcfg.ChangeCallback, error) {
	minMTU := uint32(576)
	if family == windows.AF_INET6 {
		minMTU = 1280
	}
	ourLUID := winipcfg.LUID(tunDev.LUID())
	lastLUID := winipcfg.LUID(0)
	lastIndex := ^uint32(0)
	lastMTU := uint32(0)
	doIt := func() error {
		if err := bindSocketRoute(family, binder, ourLUID, &lastLUID, &lastIndex, blackholeWhenLoop); err != nil {
			return err
		}
		if !autoMTU || lastLUID == 0 {
			return nil
		}
		ifaceRow, err := lastLUID.Interface()
		if err != nil {
			return err
		}
		if ifaceRow.MTU == 0 || lastMTU == ifaceRow.MTU {
			return nil
		}
		ipif, err := ourLUID.IPInterface(family)
		if err != nil {
			return err
		}
		ipif.NLMTU = ifaceRow.MTU - 80
		if ipif.NLMTU < minMTU {
			ipif.NLMTU = minMTU
		}
		if err := ipif.Set(); err != nil {
			return err
		}
		tunDev.ForceMTU(int(ipif.NLMTU))
		lastMTU = ifaceRow.MTU
		return nil
	}
	if err := doIt(); err != nil {
		return nil, err
	}
	var firstBurst time.Time
	var burstMu sync.Mutex
	burstTimer := time.AfterFunc(time.Hour*200, func() {
		burstMu.Lock()
		firstBurst = time.Time{}
		doIt()
		burstMu.Unlock()
	})
	burstTimer.Stop()
	bump := func() {
		burstMu.Lock()
		burstTimer.Reset(150 * time.Millisecond)
		if firstBurst.IsZero() {
			firstBurst = time.Now()
		} else if time.Since(firstBurst) > 2*time.Second {
			firstBurst = time.Time{}
			burstTimer.Stop()
			doIt()
		}
		burstMu.Unlock()
	}
	cbr, err := winipcfg.RegisterRouteChangeCallback(func(notificationType winipcfg.MibNotificationType, route *winipcfg.MibIPforwardRow2) {
		if route != nil && route.DestinationPrefix.PrefixLength == 0 {
			bump()
		}
	})
	if err != nil {
		return nil, err
	}
	cbi, err := winipcfg.RegisterInterfaceChangeCallback(func(notificationType winipcfg.MibNotificationType, iface *winipcfg.MibIPInterfaceRow) {
		if notificationType == winipcfg.MibParameterNotification {
			bump()
		}
	})
	if err != nil {
		cbr.Unregister()
		return nil, err
	}
	return []winipcfg.ChangeCallback{cbr, cbi}, nil
}
