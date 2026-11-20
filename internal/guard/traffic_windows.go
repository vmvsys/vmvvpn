//go:build windows

package guard

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// mibIfRow2 — MIB_IF_ROW2 из iphlpapi (1352 байта). Размер проверяется при компиляции.
type mibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               [16]byte
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGuid                 [16]byte
	ConnectionType              uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

// Сборка не пройдёт, если размер структуры не равен 1352 (в обе стороны).
var _ [unsafe.Sizeof(mibIfRow2{}) - 1352]byte
var _ [1352 - unsafe.Sizeof(mibIfRow2{})]byte

var pGetIfEntry2 = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIfEntry2")

// tunIfName — имя адаптера туннеля (совпадает с xcfg.TunName).
const tunIfName = "vmvvpn"

// platformTunCounters читает счётчики адаптера Wintun: InOctets — пакеты, которые Xray отдал системе
// (загрузка), OutOctets — пакеты, которые система отдала туннелю (отправка).
func platformTunCounters() (rx, tx uint64, ok bool) {
	ifc, err := net.InterfaceByName(tunIfName)
	if err != nil {
		return 0, 0, false
	}
	var row mibIfRow2
	row.InterfaceIndex = uint32(ifc.Index)
	if r, _, _ := pGetIfEntry2.Call(uintptr(unsafe.Pointer(&row))); r != 0 {
		return 0, 0, false
	}
	return row.InOctets, row.OutOctets, true
}
