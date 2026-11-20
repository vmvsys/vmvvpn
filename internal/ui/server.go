// Package ui — окно и значок в трее: локальный HTTP-сервер с веб-интерфейсом, окно (WebView2 или Edge), трей.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

// Hooks — действия, которые страница просит выполнить у процесса со значком.
type Hooks struct {
	OpenMain func(showSettings bool)
	// Diagnose собирает отчёт, сохраняет его на рабочий стол и возвращает путь к файлу.
	Diagnose func(ctx context.Context) (string, error)
}

// Server — локальный сервер интерфейса. Слушает только 127.0.0.1.
type Server struct {
	Token    string
	Port     int
	Version  string
	Platform string
	Env      func() Env
	Hooks    Hooks

	upstream http.Handler // служба (через канал) или заглушка
	ln       net.Listener
	srv      *http.Server
	// OnRequest вызывается для каждого запроса до обработки (в макете — переключение сценария).
	OnRequest func(r *http.Request)
}

// NewToken создаёт случайный секрет сессии.
func NewToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// NewServer создаёт сервер. upstream получает запросы вида /state, /settings … (без префикса /api).
func NewServer(upstream http.Handler, version, platform string, envFn func() Env) *Server {
	return &Server{Token: NewToken(), Version: version, Platform: platform, Env: envFn, upstream: upstream}
}

// Start открывает порт на 127.0.0.1 и запускает обслуживание.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s.ln = ln
	s.Port = ln.Addr().(*net.TCPAddr).Port
	s.srv = &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go s.srv.Serve(ln)
	return nil
}

// Close останавливает сервер.
func (s *Server) Close() {
	if s.srv != nil {
		_ = s.srv.Close()
	}
}

// URL возвращает адрес страницы с одноразовым входом (токен превращается в cookie).
func (s *Server) URL(path string, query url.Values) string {
	if query == nil {
		query = url.Values{}
	}
	query.Set("k", s.Token)
	return fmt.Sprintf("http://127.0.0.1:%d%s?%s", s.Port, path, query.Encode())
}

const cookieName = "vmvvpn_session"

func (s *Server) hostOK(h string) bool {
	return h == fmt.Sprintf("127.0.0.1:%d", s.Port) || h == fmt.Sprintf("localhost:%d", s.Port)
}

func (s *Server) originOK(o string) bool {
	return o == fmt.Sprintf("http://127.0.0.1:%d", s.Port) || o == fmt.Sprintf("http://localhost:%d", s.Port)
}

func tokenEq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// Handler собирает защищённый обработчик.
func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(static))

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, "/api")
			pr.Out.URL.RawPath = ""
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "vmvvpn"
			pr.Out.Host = "vmvvpn"
			pr.Out.Header.Del("Cookie")
		},
		Transport: handlerTransport{s.upstream},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "Служба VMVVPN не отвечает"})
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// защита от DNS rebinding: имя узла в запросе должно быть адресом нашего сервера
		if !s.hostOK(r.Host) {
			http.Error(w, "доступ закрыт", http.StatusForbidden)
			return
		}
		// защита от CSRF: чужой источник не допускается
		if o := r.Header.Get("Origin"); o != "" && !s.originOK(o) {
			http.Error(w, "доступ закрыт", http.StatusForbidden)
			return
		}
		if s.OnRequest != nil {
			s.OnRequest(r)
		}
		// вход по токену из ссылки: ставим cookie и убираем токен из адреса
		if k := r.URL.Query().Get("k"); k != "" && r.Method == http.MethodGet {
			if !tokenEq(k, s.Token) {
				http.Error(w, "доступ закрыт", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.Token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			q := r.URL.Query()
			q.Del("k")
			target := r.URL.Path
			if len(q) > 0 {
				target += "?" + q.Encode()
			}
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		c, err := r.Cookie(cookieName)
		if err != nil || !tokenEq(c.Value, s.Token) {
			http.Error(w, "доступ закрыт", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")

		switch {
		case r.URL.Path == "/api/ui/env" && r.Method == http.MethodGet:
			e := s.Env()
			e.Version, e.Platform = s.Version, s.Platform
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(e)
		case strings.HasPrefix(r.URL.Path, "/api/"):
			if r.Method != http.MethodGet && r.Header.Get("X-VMVPN") != "1" {
				http.Error(w, "нужен заголовок X-VMVPN", http.StatusForbidden)
				return
			}
			if r.URL.Path == "/api/ui/open-main" && r.Method == http.MethodPost {
				var req struct {
					Settings bool `json:"settings"`
				}
				_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
				if s.Hooks.OpenMain != nil {
					go s.Hooks.OpenMain(req.Settings)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
				return
			}
			proxy.ServeHTTP(w, r)
		default:
			files.ServeHTTP(w, r)
		}
	})
}

// handlerTransport выполняет запрос прямо в http.Handler (для заглушки и тестов) или в канал службы.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if rt, ok := t.h.(http.RoundTripper); ok {
		return rt.RoundTrip(r)
	}
	rec := newRecorder()
	t.h.ServeHTTP(rec, r)
	return rec.result(r), nil
}
