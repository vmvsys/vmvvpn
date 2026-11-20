//go:build windows

package api

import (
	"context"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

// PipeName — имя канала службы.
const PipeName = `\\.\pipe\VMVVPN`

// pipeSDDL: SYSTEM и администраторы — полный доступ; интерактивные пользователи — чтение и запись;
// сетевым входам доступ запрещён явно.
const pipeSDDL = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019f;;;IU)"

// Listen открывает канал службы.
func Listen(dataDir string) (net.Listener, error) {
	return winio.ListenPipe(PipeName, &winio.PipeConfig{SecurityDescriptor: pipeSDDL, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
}

// DialContext соединяется со службой.
func DialContext(dataDir string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
		}
		return winio.DialPipeContext(ctx, PipeName)
	}
}
