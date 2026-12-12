package wgnt

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"

	"vmvvpn/internal/sub"
)

const adapterName = "VMVVPN"

// Tunnel is one WireGuard NT adapter opened with wireguard.dll.
type Tunnel struct {
	handle uintptr
	dll    *windows.LazyDLL
}

// Start creates an adapter, applies Configuration, and brings it up.
// wireguard.dll is the documented WireGuard NT API:
// WireGuardCreateAdapter, WireGuardSetConfiguration, WireGuardSetAdapterState.
func Start(dir string, s sub.Server, blockIPv6 bool) (*Tunnel, error) {
	buf, err := Configuration(s, blockIPv6)
	if err != nil {
		return nil, err
	}
	dll, err := openDLL(dir)
	if err != nil {
		return nil, err
	}
	create := dll.NewProc("WireGuardCreateAdapter")
	setCfg := dll.NewProc("WireGuardSetConfiguration")
	setState := dll.NewProc("WireGuardSetAdapterState")
	getLUID := dll.NewProc("WireGuardGetAdapterLUID")
	name, _ := windows.UTF16PtrFromString(adapterName)
	kind, _ := windows.UTF16PtrFromString("WireGuard")
	handle, _, callErr := create.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(kind)), 0)
	if handle == 0 {
		return nil, fmt.Errorf("WireGuardCreateAdapter: %v", callErr)
	}
	t := &Tunnel{handle: handle, dll: dll}
	r, _, callErr := setCfg.Call(handle, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r == 0 {
		t.Close()
		return nil, fmt.Errorf("WireGuardSetConfiguration: %v", callErr)
	}
	var luid uint64
	r, _, callErr = getLUID.Call(handle, uintptr(unsafe.Pointer(&luid)))
	if r == 0 {
		t.Close()
		return nil, fmt.Errorf("WireGuardGetAdapterLUID: %v", callErr)
	}
	if err := AssignAddresses(luid, s.WG.Addresses, blockIPv6); err != nil {
		t.Close()
		return nil, err
	}
	r, _, callErr = setState.Call(handle, 1)
	if r == 0 {
		t.Close()
		return nil, fmt.Errorf("WireGuardSetAdapterState: %v", callErr)
	}
	return t, nil
}

// Close sets the adapter down and releases it with WireGuardCloseAdapter.
func (t *Tunnel) Close() {
	if t == nil || t.handle == 0 {
		return
	}
	if t.dll != nil {
		down := t.dll.NewProc("WireGuardSetAdapterState")
		down.Call(t.handle, 0)
		closeProc := t.dll.NewProc("WireGuardCloseAdapter")
		closeProc.Call(t.handle)
	}
	t.handle = 0
}

func openDLL(dir string) (*windows.LazyDLL, error) {
	path := dir + `\wireguard.dll`
	dll := windows.NewLazyDLL(path)
	if err := dll.Load(); err == nil {
		return dll, nil
	}
	dll = windows.NewLazyDLL("wireguard.dll")
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("wireguard.dll: %w", err)
	}
	return dll, nil
}

// AssignAddresses sets interface addresses with CreateUnicastIpAddressEntry.
func AssignAddresses(luid uint64, cidrs []string, blockIPv6 bool) error {
	iphlp := windows.NewLazySystemDLL("iphlpapi.dll")
	init := iphlp.NewProc("InitializeUnicastIpAddressEntry")
	create := iphlp.NewProc("CreateUnicastIpAddressEntry")
	for _, c := range cidrs {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return err
		}
		if blockIPv6 && pfx.Addr().Is6() {
			continue
		}
		var row windows.MibUnicastIpAddressRow
		init.Call(uintptr(unsafe.Pointer(&row)))
		row.InterfaceLuid = luid
		row.OnLinkPrefixLength = uint8(pfx.Bits())
		if pfx.Addr().Is4() {
			inet4 := windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: pfx.Addr().As4()}
			*(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address)) = inet4
		} else {
			row.Address = windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: pfx.Addr().As16()}
		}
		status, _, callErr := create.Call(uintptr(unsafe.Pointer(&row)))
		if status != 0 {
			return fmt.Errorf("CreateUnicastIpAddressEntry %s: %v", c, callErr)
		}
	}
	return nil
}
