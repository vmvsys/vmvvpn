// Package wgnt builds the configuration blob consumed by WireGuardSetConfiguration.
// The layout matches wireguard.h (ALIGNED 8) and the official wireguard-windows driver structs.
package wgnt

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"vmvvpn/internal/sub"
)

const (
	keyLen = 32

	allowedIPSize = 24
	peerSize      = 136
	ifaceSize     = 80

	afINET  = 2
	afINET6 = 23

	flagPeerPublic    = 1 << 0
	flagPeerPreshared = 1 << 1
	flagPeerKeepalive = 1 << 2
	flagPeerEndpoint  = 1 << 3
	flagPeerReplace   = 1 << 5

	flagIfacePrivate = 1 << 1
	flagIfaceReplace = 1 << 3
)

// ErrNotOrdinary is returned when the profile is not plain WireGuard.
// wireguard-nt speaks the ordinary protocol. AmneziaWG junk or header fields,
// and an xray finalmask, would be the wrong packets on that driver.
var ErrNotOrdinary = errors.New("profile is not ordinary WireGuard")

// Configuration is the byte buffer passed to WireGuardSetConfiguration.
func Configuration(s sub.Server, blockIPv6 bool) ([]byte, error) {
	if s.WG == nil || (s.Protocol != "wireguard" && s.Protocol != "amneziawg") {
		return nil, errors.New("not a WireGuard profile")
	}
	if !s.WG.Ordinary() {
		return nil, ErrNotOrdinary
	}
	priv, err := key(s.WG.PrivateKey)
	if err != nil {
		return nil, err
	}
	pub, err := key(s.WG.PublicKey)
	if err != nil {
		return nil, err
	}
	var psk [keyLen]byte
	flags := uint32(flagPeerPublic | flagPeerEndpoint | flagPeerReplace)
	if s.WG.PresharedKey != "" {
		psk, err = key(s.WG.PresharedKey)
		if err != nil {
			return nil, err
		}
		flags |= flagPeerPreshared
	}
	if s.WG.Keepalive > 0 {
		flags |= flagPeerKeepalive
	}
	allowed, err := allowedIPs(s.WG.AllowedIPs, blockIPv6)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, ifaceSize+peerSize+len(allowed)*allowedIPSize)
	binary.LittleEndian.PutUint32(buf[0:4], flagIfacePrivate|flagIfaceReplace)
	copy(buf[6:38], priv[:])
	binary.LittleEndian.PutUint32(buf[70:74], 1)

	peer := buf[ifaceSize:]
	binary.LittleEndian.PutUint32(peer[0:4], flags)
	copy(peer[8:40], pub[:])
	copy(peer[40:72], psk[:])
	if s.WG.Keepalive > 0 {
		binary.LittleEndian.PutUint16(peer[72:74], uint16(s.WG.Keepalive))
	}
	if err := putEndpoint(peer[76:104], s.Address, s.Port); err != nil {
		return nil, err
	}
	binary.LittleEndian.PutUint32(peer[128:132], uint32(len(allowed)))
	for i, ip := range allowed {
		copy(peer[peerSize+i*allowedIPSize:][:allowedIPSize], ip[:])
	}
	return buf, nil
}

func key(s string) ([keyLen]byte, error) {
	var out [keyLen]byte
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != keyLen {
		return out, errors.New("WireGuard key is not 32 bytes")
	}
	copy(out[:], b)
	return out, nil
}

func allowedIPs(cidrs []string, blockIPv6 bool) ([][allowedIPSize]byte, error) {
	var out [][allowedIPSize]byte
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("allowed IP %s: %w", c, err)
		}
		if blockIPv6 && pfx.Addr().Is6() {
			continue
		}
		var row [allowedIPSize]byte
		addr := pfx.Addr()
		if addr.Is4() {
			b := addr.As4()
			copy(row[0:4], b[:])
			binary.LittleEndian.PutUint16(row[16:18], afINET)
		} else {
			b := addr.As16()
			copy(row[0:16], b[:])
			binary.LittleEndian.PutUint16(row[16:18], afINET6)
		}
		row[18] = byte(pfx.Bits())
		out = append(out, row)
	}
	if len(out) == 0 {
		return nil, errors.New("no allowed IPs")
	}
	return out, nil
}

func putEndpoint(dst []byte, host string, port int) error {
	if len(dst) < 28 {
		return errors.New("endpoint buffer")
	}
	for i := range dst {
		dst[i] = 0
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("endpoint %s is not an IP: %w", host, err)
	}
	binary.LittleEndian.PutUint16(dst[0:2], afINET)
	binary.BigEndian.PutUint16(dst[2:4], uint16(port))
	if addr.Is4() {
		b := addr.As4()
		copy(dst[4:8], b[:])
		return nil
	}
	binary.LittleEndian.PutUint16(dst[0:2], afINET6)
	b := addr.As16()
	copy(dst[8:24], b[:])
	return nil
}
