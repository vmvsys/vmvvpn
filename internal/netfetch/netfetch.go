// Package netfetch — безопасная загрузка подписок и правил: только http(s), лимит размера, таймауты,
// «прямой» путь мимо туннеля и маскирование секретов в сообщениях об ошибках.
package netfetch

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Options — параметры загрузки.
type Options struct {
	MaxBytes  int64         // лимит размера ответа (по умолчанию 16 МБ)
	Timeout   time.Duration // общий таймаут одной попытки (по умолчанию 25 с)
	UserAgent string
}

func (o *Options) fill() {
	if o.MaxBytes <= 0 {
		o.MaxBytes = 16 << 20
	}
	if o.Timeout <= 0 {
		o.Timeout = 25 * time.Second
	}
	if o.UserAgent == "" {
		o.UserAgent = "VMVVPN/1.0"
	}
}

// Validate проверяет, что ссылка — http или https с адресом.
func Validate(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("ссылка пуста")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("ссылка записана неправильно")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("ссылка должна начинаться с http:// или https://")
	}
	if u.Hostname() == "" {
		return errors.New("в ссылке нет адреса сайта")
	}
	return nil
}

// MaskURL скрывает путь и параметры ссылки (в них обычно секретный токен).
func MaskURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "(некорректная ссылка)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// MaskText заменяет в произвольном тексте (например, в ошибке) полную ссылку на маскированную,
// а также любые подстроки, похожие на токен в пути.
func MaskText(text string, urls ...string) string {
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		text = strings.ReplaceAll(text, raw, MaskURL(raw))
		if u, err := url.Parse(raw); err == nil {
			if p := u.EscapedPath(); len(p) > 1 {
				text = strings.ReplaceAll(text, p, "/…")
			}
			if u.RawQuery != "" {
				text = strings.ReplaceAll(text, u.RawQuery, "…")
			}
		}
	}
	return text
}

// Get скачивает ссылку. Сначала пробует «прямой» путь (в обход туннеля, если он поднят),
// затем обычный. Секреты из ссылки в ошибки не попадают.
func Get(ctx context.Context, rawURL string, o Options) ([]byte, error) {
	o.fill()
	if err := Validate(rawURL); err != nil {
		return nil, err
	}
	var firstErr error
	for i, dialer := range dialers() {
		body, err := getOnce(ctx, rawURL, o, dialer)
		if err == nil {
			return body, nil
		}
		if firstErr == nil || i == 0 {
			firstErr = err
		}
		if ctx.Err() != nil {
			break
		}
		var he *HTTPError
		if errors.As(err, &he) {
			break // сервер ответил: другой путь не поможет
		}
	}
	return nil, firstErr
}

// HTTPError — сервер ответил не 200.
type HTTPError struct{ Status int }

func (e *HTTPError) Error() string {
	return fmt.Sprintf("сайт ответил кодом %d", e.Status)
}

func getOnce(ctx context.Context, rawURL string, o Options, dial func(ctx context.Context, network, addr string) (net.Conn, error)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, errors.New("ссылка записана неправильно")
	}
	req.Header.Set("User-Agent", o.UserAgent)
	req.Header.Set("Accept", "*/*")
	tr := &http.Transport{
		Proxy:                 nil, // системные прокси не используем: загрузка должна быть предсказуемой
		DialContext:           dial,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("слишком много перенаправлений")
			}
			if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
				return errors.New("перенаправление на недопустимый адрес")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s", MaskText(simplify(err), rawURL))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPError{Status: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, o.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("загрузка прервалась: %s", MaskText(simplify(err), rawURL))
	}
	if int64(len(body)) > o.MaxBytes {
		return nil, fmt.Errorf("файл слишком большой (больше %d МБ)", o.MaxBytes>>20)
	}
	return body, nil
}

// simplify превращает ошибку сети в понятную русскую фразу (без технических деталей и без адреса).
func simplify(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		err = ue.Err
	}
	var dns *net.DNSError
	var cert *x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &dns):
		return "не удалось найти сайт (проверьте интернет и ссылку)"
	case errors.Is(err, context.DeadlineExceeded):
		return "сайт не ответил вовремя"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "сайт отказал в соединении"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
		return "сайт оборвал соединение"
	case errors.As(err, &cert), errors.As(err, &hostErr), errors.As(err, &certInvalid):
		return "сертификат сайта не прошёл проверку"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "сайт не ответил вовремя"
	}
	msg := err.Error()
	if len(msg) > 120 {
		msg = msg[:120] + "…"
	}
	return "ошибка соединения (" + msg + ")"
}

// dialers возвращает способы соединения по порядку: прямой (мимо туннеля), затем обычный.
func dialers() []func(ctx context.Context, network, addr string) (net.Conn, error) {
	plain := (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	if d := directDialer(); d != nil {
		return []func(ctx context.Context, network, addr string) (net.Conn, error){d, plain}
	}
	return []func(ctx context.Context, network, addr string) (net.Conn, error){plain}
}

// DialDirect соединяется в обход туннеля (через физический адаптер); где такого пути нет — обычное соединение.
// Нужно, например, чтобы измерить пинг до VPN-сервера, а не до сервера «через самого себя».
func DialDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	if d := directDialer(); d != nil {
		return d(ctx, network, addr)
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
}
