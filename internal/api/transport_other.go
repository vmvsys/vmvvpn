//go:build !windows

package api

import (
	"context"
	"net"
	"os"
	"path/filepath"
)

func sockPath(dataDir string) string { return filepath.Join(dataDir, "api.sock") }

// Listen открывает unix-сокет в каталоге данных (на Mac/Linux — только для разработки и тестов).
func Listen(dataDir string) (net.Listener, error) {
	p := sockPath(dataDir)
	_ = os.Remove(p)
	l, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(p, 0o600)
	return l, nil
}

// DialContext соединяется со службой.
func DialContext(dataDir string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sockPath(dataDir))
	}
}
