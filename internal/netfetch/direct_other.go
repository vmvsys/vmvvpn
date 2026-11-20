//go:build !windows

package netfetch

import (
	"context"
	"net"
)

// На не-Windows «прямого» пути нет: туннель здесь не используется.
func directDialer() func(ctx context.Context, network, addr string) (net.Conn, error) { return nil }
