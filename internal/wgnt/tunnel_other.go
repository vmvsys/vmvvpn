//go:build !windows

package wgnt

import (
	"errors"

	"vmvvpn/internal/sub"
)

// Tunnel is the Windows WireGuard adapter. It exists only on Windows.
type Tunnel struct{}

// Start reports that wireguard.dll is a Windows API.
func Start(dir string, s sub.Server, blockIPv6 bool) (*Tunnel, error) {
	if _, err := Configuration(s, blockIPv6); err != nil {
		return nil, err
	}
	return nil, errors.New("WireGuardCreateAdapter is a Windows API")
}

// Close is a no-op off Windows.
func (t *Tunnel) Close() {}
