// Package sub загружает и разбирает подписки: base64-списки vless://, простой текст и JSON-конфиги Xray.
package sub

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"vmvvpn/internal/netfetch"
)

// Server — один сервер из подписки.
type Server struct {
	// Protocol is empty or "vless" for the existing path, "wireguard", or "amneziawg".
	Protocol   string         `json:"protocol,omitempty"`
	Remark     string         `json:"remark"`
	Address    string         `json:"address"`
	Port       int            `json:"port"`
	ID         string         `json:"id,omitempty"`
	Flow       string         `json:"flow,omitempty"`
	Encryption string         `json:"encryption,omitempty"`
	Network    string         `json:"network"`  // raw | xhttp | ws | grpc | httpupgrade | json
	Security   string         `json:"security"` // none | tls | reality
	SNI        string         `json:"sni,omitempty"`
	Finger     string         `json:"fp,omitempty"`
	ALPN       []string       `json:"alpn,omitempty"`
	Host       string         `json:"host,omitempty"`
	Path       string         `json:"path,omitempty"`
	Mode       string         `json:"mode,omitempty"`
	Extra      map[string]any `json:"extra,omitempty"`
	PublicKey  string         `json:"pbk,omitempty"`
	ShortID    string         `json:"sid,omitempty"`
	SpiderX    string         `json:"spx,omitempty"`
	PQV        string         `json:"pqv,omitempty"`
	FinalMask  map[string]any `json:"fm,omitempty"`
	Service    string         `json:"service_name,omitempty"`
	Authority  string         `json:"authority,omitempty"`
	MultiMode  bool           `json:"multi_mode,omitempty"`

	// Outbound — готовый outbound из JSON-подписки (Network == "json").
	Outbound map[string]any `json:"outbound,omitempty"`

	// WG is set for wireguard:// and for an AmneziaWG vpn:// profile.
	WG *WireGuard `json:"wg,omitempty"`
}

// Key — стабильный отпечаток сервера: меняется, если изменились параметры подключения.
func (s Server) Key() string {
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

func (s Server) String() string {
	name := s.Remark
	if name == "" {
		name = "(без названия)"
	}
	return fmt.Sprintf("%s — %s:%d [%s/%s]", name, s.Address, s.Port, s.Network, s.Security)
}

// Result — итог разбора подписки.
type Result struct {
	Servers []Server
	Skipped []string // причины пропуска ссылок
}

const maxBody = 8 << 20

// Fetch скачивает подписку: прямым путём (в обход туннеля), затем обычным.
func Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	body, err := netfetch.Get(ctx, rawURL, netfetch.Options{MaxBytes: maxBody, UserAgent: "VMVVPN/1.0"})
	if err != nil {
		return nil, fmt.Errorf("загрузка подписки: %w", err)
	}
	return body, nil
}

// MaskURL скрывает путь и параметры ссылки (в них обычно секретный токен).
func MaskURL(raw string) string { return netfetch.MaskURL(raw) }

// Decode разбирает тело подписки.
func Decode(body []byte) (Result, error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\uFEFF"))
	if text == "" {
		return Result{}, errors.New("пустой ответ подписки")
	}
	if text[0] == '{' || text[0] == '[' {
		return decodeJSON([]byte(text))
	}
	if !strings.Contains(text, "://") {
		dec, ok := tryBase64(text)
		if !ok {
			return Result{}, errors.New("не удалось распознать формат подписки")
		}
		text = strings.TrimSpace(dec)
		if text != "" && (text[0] == '{' || text[0] == '[') {
			return decodeJSON([]byte(text))
		}
	}
	var res Result
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		srv, err := parseSubscriptionLine(line)
		if err != nil {
			res.Skipped = append(res.Skipped, err.Error())
			continue
		}
		res.Servers = append(res.Servers, srv)
	}
	if len(res.Servers) == 0 {
		return res, errors.New("в подписке нет поддерживаемых серверов")
	}
	return res, nil
}

func parseSubscriptionLine(line string) (Server, error) {
	switch {
	case strings.HasPrefix(strings.ToLower(line), "vless://"):
		return ParseLink(line)
	case strings.HasPrefix(strings.ToLower(line), "wireguard://"):
		return ParseWireGuard(line)
	case strings.HasPrefix(strings.ToLower(line), "vpn://"):
		return ParseAmneziaWG(line)
	default:
		return Server{}, errors.New("неподдерживаемая схема: " + schemeOf(line))
	}
}

func schemeOf(s string) string {
	if i := strings.Index(s, "://"); i > 0 && i < 12 {
		return s[:i]
	}
	return "?"
}

func tryBase64(s string) (string, bool) {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	clean := strings.TrimRight(b.String(), "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if out, err := enc.DecodeString(clean); err == nil && len(out) > 0 {
			return string(out), true
		}
	}
	return "", false
}

// ParseLink разбирает ссылку vless://.
func ParseLink(link string) (Server, error) {
	link = strings.TrimSpace(link)
	if !strings.HasPrefix(strings.ToLower(link), "vless://") {
		return Server{}, errors.New("не vless://")
	}
	u, err := url.Parse(link)
	if err != nil {
		return Server{}, fmt.Errorf("некорректная ссылка: %v", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return Server{}, errors.New("нет UUID пользователя")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 {
		return Server{}, errors.New("некорректный порт")
	}
	host := u.Hostname()
	if host == "" {
		return Server{}, errors.New("нет адреса сервера")
	}
	q := u.Query()
	s := Server{
		Remark:     strings.TrimSpace(u.Fragment),
		Address:    host,
		Port:       port,
		ID:         u.User.Username(),
		Flow:       q.Get("flow"),
		Encryption: orDefault(q.Get("encryption"), "none"),
		SNI:        orDefault(q.Get("sni"), q.Get("peer")),
		Finger:     q.Get("fp"),
		Host:       q.Get("host"),
		Path:       q.Get("path"),
		Mode:       q.Get("mode"),
		PublicKey:  firstQuery(q, "pbk", "publicKey", "password"),
		ShortID:    firstQuery(q, "sid", "shortId"),
		SpiderX:    firstQuery(q, "spx", "spiderX"),
		PQV:        q.Get("pqv"),
		Service:    q.Get("serviceName"),
		Authority:  q.Get("authority"),
	}
	if a := q.Get("alpn"); a != "" {
		for _, p := range strings.Split(a, ",") {
			if p = strings.TrimSpace(p); p != "" {
				s.ALPN = append(s.ALPN, p)
			}
		}
	}

	switch strings.ToLower(q.Get("type")) {
	case "", "tcp", "raw":
		s.Network = "raw"
		if ht := strings.ToLower(q.Get("headerType")); ht != "" && ht != "none" {
			return Server{}, fmt.Errorf("%s: TCP с headerType=%s не поддерживается", label(s), ht)
		}
	case "xhttp", "splithttp":
		s.Network = "xhttp"
		if s.Path == "" {
			s.Path = "/"
		}
		if s.Mode == "" {
			s.Mode = "auto"
		}
	case "ws", "websocket":
		s.Network = "ws"
		if s.Path == "" {
			s.Path = "/"
		}
	case "grpc", "gun":
		s.Network = "grpc"
		s.MultiMode = strings.EqualFold(q.Get("mode"), "multi")
	case "httpupgrade":
		s.Network = "httpupgrade"
		if s.Path == "" {
			s.Path = "/"
		}
	default:
		return Server{}, fmt.Errorf("%s: транспорт %q не поддерживается", label(s), q.Get("type"))
	}

	switch sec := strings.ToLower(q.Get("security")); sec {
	case "", "none":
		s.Security = "none"
	case "tls", "xtls":
		s.Security = "tls"
	case "reality":
		s.Security = "reality"
		if s.PublicKey == "" {
			return Server{}, fmt.Errorf("%s: REALITY без publicKey (pbk)", label(s))
		}
		if s.Finger == "" {
			s.Finger = "chrome"
		}
	default:
		return Server{}, fmt.Errorf("%s: security=%q не поддерживается", label(s), sec)
	}

	if e := q.Get("extra"); e != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(e), &m); err != nil {
			return Server{}, fmt.Errorf("%s: параметр extra не разобран: %v", label(s), err)
		}
		s.Extra = m
	}
	if e := q.Get("fm"); e != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(e), &m); err != nil || m == nil {
			if err == nil {
				err = errors.New("ожидался объект JSON")
			}
			return Server{}, fmt.Errorf("%s: параметр fm не разобран: %v", label(s), err)
		}
		s.FinalMask = m
	}
	return s, nil
}

// firstQuery возвращает первое непустое значение query-параметра.
// Shadowrocket и панели пишут ключ Reality как pbk, publicKey или password.
func firstQuery(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func label(s Server) string {
	if s.Remark != "" {
		return s.Remark
	}
	return s.Address
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// ---------- JSON-подписки ----------

func decodeJSON(b []byte) (Result, error) {
	var items []map[string]any
	if b[0] == '[' {
		if err := json.Unmarshal(b, &items); err != nil {
			return Result{}, fmt.Errorf("JSON-подписка: %w", err)
		}
	} else {
		var one map[string]any
		if err := json.Unmarshal(b, &one); err != nil {
			return Result{}, fmt.Errorf("JSON-подписка: %w", err)
		}
		items = []map[string]any{one}
	}
	var res Result
	for i, cfg := range items {
		outs := proxyOutbounds(cfg)
		if len(outs) == 0 {
			res.Skipped = append(res.Skipped, fmt.Sprintf("конфиг #%d: нет прокси-outbound", i+1))
			continue
		}
		for _, out := range outs {
			addr, port := outboundEndpoint(out)
			if addr == "" || port == 0 {
				res.Skipped = append(res.Skipped, fmt.Sprintf("конфиг #%d: не найден адрес сервера", i+1))
				continue
			}
			remark, _ := cfg["remarks"].(string)
			tag, _ := out["tag"].(string)
			if remark == "" {
				remark = tag
			}
			if remark == "" {
				remark = fmt.Sprintf("json-%d", i+1)
			}
			if len(outs) > 1 && tag != "" {
				remark = tag
			}
			res.Servers = append(res.Servers, Server{
				Remark: remark, Address: addr, Port: port,
				Network: "json", Security: "json", Outbound: out,
			})
		}
	}
	if len(res.Servers) == 0 {
		return res, errors.New("в JSON-подписке нет подходящих серверов")
	}
	return res, nil
}

var proxyProtocols = map[string]bool{"vless": true, "vmess": true, "trojan": true, "shadowsocks": true}

// proxyOutbounds возвращает каждый прокси-outbound. Раньше брался только один
// (с меткой proxy), и второй профиль в том же JSON пропадал.
func proxyOutbounds(cfg map[string]any) []map[string]any {
	outs, _ := cfg["outbounds"].([]any)
	var all []map[string]any
	for _, o := range outs {
		m, ok := o.(map[string]any)
		if !ok {
			continue
		}
		proto, _ := m["protocol"].(string)
		if proxyProtocols[proto] {
			all = append(all, m)
		}
	}
	return all
}

func outboundEndpoint(out map[string]any) (string, int) {
	settings, _ := out["settings"].(map[string]any)
	if settings == nil {
		return "", 0
	}
	for _, key := range []string{"vnext", "servers"} {
		if arr, ok := settings[key].([]any); ok && len(arr) > 0 {
			if m, ok := arr[0].(map[string]any); ok {
				return strField(m["address"]), intField(m["port"])
			}
		}
	}
	return strField(settings["address"]), intField(settings["port"])
}

func strField(v any) string {
	s, _ := v.(string)
	return s
}

func intField(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}
