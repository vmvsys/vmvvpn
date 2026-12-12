//go:build !windows

package awg

import (
	"errors"

	"vmvvpn/internal/sub"
)

// Tunnel is the AmneziaWG Windows tunnel. It is created only on Windows.
type Tunnel struct{}

// Start checks the UAPI configuration and reports that the tunnel is Windows-only.
func Start(s sub.Server, blockIPv6 bool) (*Tunnel, error) {
	if _, err := UAPI(s, blockIPv6); err != nil {
		return nil, err
	}
	return nil, errors.New("the AmneziaWG Windows tunnel uses Wintun and IpcSet")
}

// Close is a no-op off Windows.
func (t *Tunnel) Close() {}
