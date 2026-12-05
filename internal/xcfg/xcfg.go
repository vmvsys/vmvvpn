// Package xcfg собирает конфигурацию Xray с TUN-входом для Windows.
package xcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"vmvvpn/internal/rules"
	"vmvvpn/internal/sub"
)

// TunName — имя адаптера Wintun. Существующий адаптер с таким именем переиспользуется.
const TunName = "vmvvpn"

// Params — всё, что нужно для сборки конфига.
type Params struct {
	Server sub.Server
	// ConnectAddr — IP, к которому подключаемся (результат разрешения имени сервера заранее,
	// чтобы не зависеть от DNS внутри туннеля). Пусто — используется адрес из подписки.
	ConnectAddr string

	BypassRU      bool
	BypassDomains []string
	NoGeo         bool // не использовать geoip.dat (запасной вариант, если файл не читается)
	IPv6Block     bool
	// IPv6Unusable — у компьютера нет рабочего IPv6 (нет глобального адреса или шлюза). Тогда IPv6 не заводится
	// в TUN совсем: приложения получают мгновенный отказ и сразу переходят на IPv4, а не зависают на «принятом»
	// туннелем соединении. Само по себе означает и блокировку IPv6.
	IPv6Unusable bool
	BlockQUIC    bool
	BlockDNSLeak bool
	TunDNS       []string
	LogLevel     string

	// Rules — скомпилированный конфиг Shadowrocket. Если задан, он полностью определяет маршрутизацию и DNS
	// (настройки BypassRU, BypassDomains, IPv6Block, BlockQUIC тогда не используются).
	Rules *rules.Compiled

	// DirectDNS — DNS-серверы провайдера (IPv4, "ip" или "ip:порт"), которым разрешаются домены правил DIRECT, если в
	// конфиге включён dns-direct-system. Определяются на компьютере (netfetch.PhysicalDNSServers).
	DirectDNS []string

	// Mode: "" или "rules" — маршрутизация по правилам; "global" — всё через VPN (кроме локальной сети);
	// "direct" — всё напрямую (туннель поднят, но весь трафик выходит мимо сервера).
	Mode string
	// KillSwitch — фильтры Windows (WFP) в Xray: пока он работает, трафик других программ выходит только через TUN.
	KillSwitch bool
	// RouteLog — Xray пишет уровень info: из его строк «taking detour» собирается журнал маршрутов
	// (в файл журнала Xray попадают только строки нужного уровня, см. guard).
	RouteLog bool

	// UDPMode: "" или "native" — UDP как есть (при flow=xtls-rprx-vision Xray сам использует XUDP);
	// "xudp" — принудительно включить XUDP (mux только для UDP): полноконусный NAT для STUN/звонков.
	UDPMode string

	// UseMethodKey — писать ключ транспорта как "method" вместо "network"
	// (в новейших версиях Xray документация переименовала поле).
	UseMethodKey bool
}

// Build возвращает JSON конфигурации Xray.
func Build(p Params) ([]byte, error) {
	out, err := buildOutbound(p)
	if err != nil {
		return nil, err
	}
	level := p.LogLevel
	if level == "" {
		level = "warning"
	}
	if p.RouteLog && (level == "warning" || level == "error") {
		level = "info"
	}
	outbounds := []any{
		out,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": level},
		"inbounds":  []any{tunInbound(p)},
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          routingRules(p),
		},
	}
	if p.useRules() {
		if p.Rules.DNSHijack {
			cfg["outbounds"] = append(outbounds, map[string]any{"tag": rules.TagDNSOut, "protocol": "dns"})
		}
		if p.Rules.DNS != nil {
			cfg["dns"] = p.Rules.DNS
			if dns, rl, ok := withDirectDNS(p); ok {
				cfg["dns"] = dns
				cfg["routing"].(map[string]any)["rules"] = rl
			}
		}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func tunInbound(p Params) map[string]any {
	dns := p.TunDNS
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "8.8.8.8"}
	}
	gateway := []string{"198.18.0.1/16", "fc00::1/64"}
	routes := []string{"0.0.0.0/0", "::/0"}
	if p.IPv6Unusable {
		gateway, routes = gateway[:1], routes[:1]
	}
	settings := map[string]any{
		"name":                   TunName,
		"desc":                   "VMVVPN",
		"mtu":                    1500,
		"gateway":                gateway,
		"dns":                    dns,
		"autoSystemRoutingTable": routes,
		"autoOutboundsInterface": "auto",
	}
	switch {
	case p.KillSwitch:
		// всё, кроме локальной сети, выходит только через TUN; включает защиту DNS
		settings["autoSystemWfpBlockLeak"] = []string{"allexceptlan"}
	case p.BlockDNSLeak:
		settings["autoSystemWfpBlockLeak"] = []string{"dns", "misconfigtun"}
	}
	return map[string]any{
		"tag":      "tun-in",
		"protocol": "tun",
		"settings": settings,
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls", "quic"},
			"routeOnly":    true,
		},
	}
}

// useRules — маршрутизацию задают правила из конфига (режим «по правилам»).
func (p Params) useRules() bool { return p.Rules != nil && (p.Mode == "" || p.Mode == "rules") }

func routingRules(p Params) []any {
	switch p.Mode {
	case "global", "direct":
		final := "proxy"
		if p.Mode == "direct" {
			final = "direct"
		}
		r := []any{map[string]any{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"}}
		if p.IPv6Block && p.Mode == "global" {
			r = append(r, map[string]any{"type": "field", "ip": []string{"::/0"}, "outboundTag": "block"})
		}
		if p.BlockQUIC && p.Mode == "global" {
			r = append(r, map[string]any{"type": "field", "network": "udp", "port": "443", "outboundTag": "block"})
		}
		return append(r, map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": final})
	}
	if p.Rules != nil {
		out := make([]any, len(p.Rules.Rules))
		for i, r := range p.Rules.Rules {
			out[i] = r
		}
		return out
	}
	var r []any
	r = append(r, map[string]any{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"})
	if p.BypassRU {
		if len(p.BypassDomains) > 0 {
			r = append(r, map[string]any{"type": "field", "domain": p.BypassDomains, "outboundTag": "direct"})
		}
		if !p.NoGeo {
			r = append(r, map[string]any{"type": "field", "ip": []string{"geoip:ru"}, "outboundTag": "direct"})
		}
	}
	if p.IPv6Block {
		r = append(r, map[string]any{"type": "field", "ip": []string{"::/0"}, "outboundTag": "block"})
	}
	if p.BlockQUIC {
		r = append(r, map[string]any{"type": "field", "network": "udp", "port": "443", "outboundTag": "block"})
	}
	return r
}

func streamKey(p Params) string {
	if p.UseMethodKey {
		return "method"
	}
	return "network"
}

// Outbound возвращает только исходящее подключение proxy (используется тестами UDP и проверками).
func Outbound(p Params) (map[string]any, error) { return buildOutbound(p) }

func buildOutbound(p Params) (map[string]any, error) {
	s := p.Server
	connect := p.ConnectAddr
	if connect == "" {
		connect = s.Address
	}
	replaced := connect != s.Address

	if s.Network == "json" {
		return rawOutbound(s, connect, replaced)
	}
	if s.ID == "" {
		return nil, errors.New("у сервера нет UUID")
	}

	user := map[string]any{"id": s.ID, "encryption": orDefault(s.Encryption, "none"), "level": 0}
	if s.Flow != "" {
		user["flow"] = s.Flow
	}
	stream := map[string]any{streamKey(p): s.Network}

	// Имя для SNI/Host: если подключаемся по IP, исходное имя нужно сохранить.
	nameForTLS := s.SNI
	if nameForTLS == "" && replaced {
		nameForTLS = s.Address
	}

	switch s.Security {
	case "reality":
		// Пустой sni и доменный хост: serverName — этот хост, не IP подключения.
		// Явный sni не заменяется. Хост-IP остаётся с пустым serverName (Client Hello без SNI).
		serverName := s.SNI
		if serverName == "" && !IsIP(s.Address) {
			serverName = s.Address
		}
		rs := map[string]any{
			"serverName":  serverName,
			"fingerprint": orDefault(s.Finger, "chrome"),
			"publicKey":   s.PublicKey,
			"shortId":     s.ShortID,
		}
		if s.SpiderX != "" {
			rs["spiderX"] = s.SpiderX
		}
		if s.PQV != "" {
			rs["mldsa65Verify"] = s.PQV
		}
		stream["security"] = "reality"
		stream["realitySettings"] = rs
	case "tls":
		ts := map[string]any{}
		if nameForTLS != "" {
			ts["serverName"] = nameForTLS
		}
		if s.Finger != "" {
			ts["fingerprint"] = s.Finger
		}
		if len(s.ALPN) > 0 {
			ts["alpn"] = s.ALPN
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = ts
	default:
		stream["security"] = "none"
	}

	hostHeader := s.Host
	if hostHeader == "" && replaced {
		hostHeader = s.Address
	}

	switch s.Network {
	case "raw":
		// без дополнительных настроек
	case "xhttp":
		xs := map[string]any{"path": orDefault(s.Path, "/"), "mode": orDefault(s.Mode, "auto")}
		if hostHeader != "" {
			xs["host"] = hostHeader
		}
		if len(s.Extra) > 0 {
			xs["extra"] = s.Extra
		}
		stream["xhttpSettings"] = xs
	case "ws":
		ws := map[string]any{"path": orDefault(s.Path, "/")}
		if hostHeader != "" {
			ws["headers"] = map[string]any{"Host": hostHeader}
		}
		stream["wsSettings"] = ws
	case "grpc":
		gs := map[string]any{"serviceName": s.Service, "multiMode": s.MultiMode}
		if s.Authority != "" {
			gs["authority"] = s.Authority
		}
		stream["grpcSettings"] = gs
	case "httpupgrade":
		hs := map[string]any{"path": orDefault(s.Path, "/")}
		if hostHeader != "" {
			hs["host"] = hostHeader
		}
		stream["httpupgradeSettings"] = hs
	default:
		return nil, fmt.Errorf("транспорт %q не поддерживается", s.Network)
	}

	if s.FinalMask != nil {
		stream["finalmask"] = s.FinalMask
	}

	ob := map[string]any{
		"tag":      "proxy",
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{map[string]any{
				"address": connect,
				"port":    s.Port,
				"users":   []any{user},
			}},
		},
		"streamSettings": stream,
	}
	if p.UDPMode == "xudp" {
		ob["mux"] = xudpMux()
	}
	return ob, nil
}

// xudpMux — mux только для UDP (XUDP): TCP идёт обычным путём (concurrency=-1).
// Документация Xray: outbound.md, MuxObject (xudpConcurrency, xudpProxyUDP443).
func xudpMux() map[string]any {
	return map[string]any{"enabled": true, "concurrency": -1, "xudpConcurrency": 16, "xudpProxyUDP443": "reject"}
}

// rawOutbound использует готовый outbound из JSON-подписки, подменяя адрес на IP.
func rawOutbound(s sub.Server, connect string, replaced bool) (map[string]any, error) {
	if s.Outbound == nil {
		return nil, errors.New("в JSON-подписке нет outbound")
	}
	// глубокая копия через JSON, чтобы не менять исходные данные
	raw, err := json.Marshal(s.Outbound)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	out["tag"] = "proxy"
	if replaced {
		setAddress(out, connect)
		fillServerName(out, s.Address)
	}
	return out, nil
}

func setAddress(out map[string]any, ip string) {
	settings, _ := out["settings"].(map[string]any)
	if settings == nil {
		return
	}
	for _, key := range []string{"vnext", "servers"} {
		if arr, ok := settings[key].([]any); ok && len(arr) > 0 {
			if m, ok := arr[0].(map[string]any); ok {
				m["address"] = ip
				return
			}
		}
	}
	if _, ok := settings["address"]; ok {
		settings["address"] = ip
	}
}

func fillServerName(out map[string]any, name string) {
	stream, _ := out["streamSettings"].(map[string]any)
	if stream == nil {
		return
	}
	for _, key := range []string{"tlsSettings", "realitySettings"} {
		if m, ok := stream[key].(map[string]any); ok {
			if v, _ := m["serverName"].(string); v == "" {
				m["serverName"] = name
			}
		}
	}
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// IsIP сообщает, является ли строка IP-адресом.
func IsIP(s string) bool { return net.ParseIP(strings.Trim(s, "[]")) != nil }

// DirectDNSTag — метка DNS-серверов провайдера в конфиге Xray (по ней запросы к ним направляются напрямую).
const DirectDNSTag = "dns-direct"

// withDirectDNS добавляет DNS провайдера для доменов правил DIRECT (dns-direct-system): отдельный сервер с
// перечнем этих доменов стоит перед остальными, а запросы к нему идут напрямую, мимо VPN. Остальные домены
// по-прежнему разрешаются через VPN. Возвращает ok=false, если делать нечего.
func withDirectDNS(p Params) (dns map[string]any, ruleList []any, ok bool) {
	if p.Rules == nil || !p.Rules.DirectDNS || len(p.Rules.DirectDomains) == 0 || len(p.DirectDNS) == 0 || p.Rules.DNS == nil {
		return nil, nil, false
	}
	raw, err := json.Marshal(p.Rules.DNS)
	if err != nil || json.Unmarshal(raw, &dns) != nil {
		return nil, nil, false
	}
	var entries []any
	for _, s := range p.DirectDNS {
		host, port := s, 0
		if h, ps, err := net.SplitHostPort(s); err == nil {
			if n, err := strconv.Atoi(ps); err == nil {
				host, port = h, n
			}
		}
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is4() {
			continue
		}
		// метка сервера делает его запросы отличимыми для маршрутизации: правило ниже действует именно на них,
		// а не на адрес (публичный DNS на адаптере может совпасть с резервным DNS, который обязан идти через VPN)
		e := map[string]any{"address": host, "domains": p.Rules.DirectDomains, "skipFallback": true, "tag": DirectDNSTag}
		if port != 0 && port != 53 {
			e["port"] = port
		}
		entries = append(entries, e)
		if len(entries) == 2 { // два сервера достаточно
			break
		}
	}
	if len(entries) == 0 {
		return nil, nil, false
	}
	old, _ := dns["servers"].([]any)
	dns["servers"] = append(entries, old...)

	// запросы DNS-модуля к серверу провайдера идут напрямую; остальные запросы модуля — через VPN (правило ниже)
	direct := map[string]any{"type": "field", "inboundTag": []string{DirectDNSTag}, "outboundTag": "direct"}
	src := routingRules(p)
	inserted := false
	for _, r := range src {
		if m, ok := r.(map[string]any); ok && !inserted && m["outboundTag"] == rules.TagProxy {
			if tags, _ := m["inboundTag"].([]string); len(tags) == 1 && tags[0] == rules.TagDNSInternal {
				ruleList = append(ruleList, direct)
				inserted = true
			}
		}
		ruleList = append(ruleList, r)
	}
	if !inserted { // без правила для DNS-модуля: ставим сразу после перехвата DNS и частных адресов
		return nil, nil, false
	}
	return dns, ruleList, true
}
