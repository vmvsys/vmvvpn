package api

import (
	"context"
	"net"
	"net/http"
	"time"
)

// Serve запускает API на канале и работает, пока ctx не отменён.
func Serve(ctx context.Context, dataDir string, h http.Handler, logf func(string, ...any)) error {
	l, err := Listen(dataDir)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	logf("API управления слушает %s", l.Addr())
	if err := srv.Serve(l); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// Client возвращает HTTP-клиент для разговора со службой (адрес в запросах игнорируется).
func Client(dataDir string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{DialContext: DialContext(dataDir), DisableKeepAlives: true},
		Timeout:   5 * time.Minute,
	}
}

// ServiceRoundTripper — транспорт для обратного прокси к службе.
func ServiceRoundTripper(dataDir string) http.RoundTripper {
	return &http.Transport{DialContext: DialContext(dataDir), DisableKeepAlives: true, ResponseHeaderTimeout: 5 * time.Minute}
}

var _ = net.IPv4len
