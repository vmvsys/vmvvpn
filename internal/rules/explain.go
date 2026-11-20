package rules

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Проверка правил: «куда пойдёт этот домен или IP». Выбор делается двумя независимыми способами:
//   - по правилам Xray, которые реально выполняются (так идёт трафик),
//   - по строкам исходного конфига Shadowrocket (так задумал автор конфига).
// Если ответы расходятся, это ошибка перевода конфига — её видно сразу.

// Target — что проверяем.
type Target struct {
	Input  string       // как ввёл пользователь
	Domain string       // пусто, если введён IP
	IPs    []netip.Addr // адреса назначения (введённый IP или результат DNS)
	Port   int          // 0 — 443
	UDP    bool
}

// Hit — какое правило сработало.
type Hit struct {
	Outbound string `json:"outbound"`         // proxy | direct | block | dns-out
	Index    int    `json:"index,omitempty"`  // номер правила Xray (с 1)
	Entry    string `json:"entry,omitempty"`  // условие, которое совпало: domain:yandex.ru, 77.88.0.0/18 …
	Line     int    `json:"line,omitempty"`   // строка конфига или списка
	Text     string `json:"text,omitempty"`   // текст строки
	Source   string `json:"source,omitempty"` // список (маскированная ссылка), если правило из RULE-SET
	Service  string `json:"service,omitempty"`
}

// Result — итог для одного адреса назначения.
type Result struct {
	IP     string `json:"ip,omitempty"`
	Xray   Hit    `json:"xray"`
	Config *Hit   `json:"config,omitempty"`
	Agree  bool   `json:"agree"`
}

// Explanation — полный ответ.
type Explanation struct {
	Input   string   `json:"input"`
	Domain  string   `json:"domain,omitempty"`
	IPs     []string `json:"ips,omitempty"`
	Port    int      `json:"port"`
	Network string   `json:"network"`
	Results []Result `json:"results"`
	Notes   []string `json:"notes,omitempty"`
}

// GeoLookup отвечает, входит ли адрес в страну geoip:xx. Реализация: LoadGeoIP.
type GeoLookup func(code string, ip netip.Addr) (bool, error)

// ParseTarget разбирает ввод: домен, IP, host:port, [IPv6]:port, URL.
func ParseTarget(input string) (Target, error) {
	in := strings.TrimSpace(input)
	if in == "" {
		return Target{}, errors.New("введите домен или IP-адрес")
	}
	t := Target{Input: in, Port: 443}
	s := in
	if i := strings.Index(s, "://"); i > 0 {
		switch strings.ToLower(s[:i]) {
		case "http":
			t.Port = 80
		case "https":
			t.Port = 443
		}
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	host := s
	if strings.HasPrefix(s, "[") { // [IPv6]:port
		if j := strings.Index(s, "]"); j > 0 {
			host = s[1:j]
			if rest := s[j+1:]; strings.HasPrefix(rest, ":") {
				if p, err := strconv.Atoi(rest[1:]); err == nil {
					t.Port = p
				}
			}
		}
	} else if strings.Count(s, ":") == 1 {
		h, p, _ := strings.Cut(s, ":")
		if pn, err := strconv.Atoi(p); err == nil && pn > 0 && pn < 65536 {
			host, t.Port = h, pn
		}
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return Target{}, errors.New("не удалось разобрать адрес")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		t.IPs = []netip.Addr{ip.Unmap()}
		return t, nil
	}
	if strings.ContainsAny(host, " ,;\"'<>") || !strings.Contains(host, ".") && host != "localhost" {
		return Target{}, errors.New("это не похоже на домен или IP-адрес")
	}
	t.Domain = host
	return t, nil
}

// Resolve определяет IP-адреса домена обычным системным DNS (для адреса вида IP ничего не делает).
func (t *Target) Resolve(ctx context.Context) error {
	if t.Domain == "" || len(t.IPs) > 0 {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", t.Domain)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		t.IPs = append(t.IPs, ip.Unmap())
	}
	return nil
}

// ---------- сопоставление условий ----------

type matcher struct {
	geo     GeoLookup
	unknown map[string]bool
	geoErr  error
}

func (m *matcher) domainMatches(entry, d string) bool {
	e := strings.ToLower(entry)
	switch {
	case strings.HasPrefix(e, "domain:"):
		x := e[7:]
		return d == x || strings.HasSuffix(d, "."+x)
	case strings.HasPrefix(e, "full:"):
		return d == e[5:]
	case strings.HasPrefix(e, "keyword:"):
		return strings.Contains(d, e[8:])
	case strings.HasPrefix(e, "regexp:"):
		re, err := regexp.Compile(entry[7:])
		return err == nil && re.MatchString(d)
	case strings.HasPrefix(e, "geosite:"), strings.HasPrefix(e, "ext:"), strings.HasPrefix(e, "dotless:"):
		m.unknown[entry] = true
		return false
	}
	return strings.Contains(d, e) // без префикса Xray ищет подстроку
}

func isPrivate(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() ||
		(ip.Is4() && (ip.As4()[0] == 100 && ip.As4()[1]&0xC0 == 64 || ip.As4()[0] == 198 && ip.As4()[1]&0xFE == 18))
}

func (m *matcher) ipMatches(entry string, ip netip.Addr) bool {
	e := strings.ToLower(entry)
	if strings.HasPrefix(e, "geoip:") {
		code := e[6:]
		if code == "private" {
			return isPrivate(ip)
		}
		if m.geo == nil {
			m.unknown[entry] = true
			return false
		}
		ok, err := m.geo(code, ip)
		if err != nil {
			m.geoErr = err
			m.unknown[entry] = true
		}
		return ok
	}
	if p, err := netip.ParsePrefix(e); err == nil {
		return p.Contains(ip)
	}
	if a, err := netip.ParseAddr(e); err == nil {
		return a == ip
	}
	return false
}

func portMatches(spec string, port int) bool {
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, e1 := strconv.Atoi(a)
			hi, e2 := strconv.Atoi(b)
			if e1 == nil && e2 == nil && port >= lo && port <= hi {
				return true
			}
		} else if n, err := strconv.Atoi(part); err == nil && n == port {
			return true
		}
	}
	return false
}

func networkMatches(spec string, udp bool) bool {
	want := "tcp"
	if udp {
		want = "udp"
	}
	for _, n := range strings.Split(spec, ",") {
		if strings.TrimSpace(strings.ToLower(n)) == want {
			return true
		}
	}
	return false
}

// matchCond проверяет условие в виде, общем для Xray и конфига (поля — по И, значения внутри поля — по ИЛИ).
func (m *matcher) matchCond(domains, ips []string, port, network string, t Target, ip netip.Addr, hasIP bool) (bool, string) {
	entry := ""
	if len(domains) > 0 {
		if t.Domain == "" {
			return false, ""
		}
		found := false
		for _, e := range domains {
			if m.domainMatches(e, t.Domain) {
				found, entry = true, e
				break
			}
		}
		if !found {
			return false, ""
		}
	}
	if len(ips) > 0 {
		if !hasIP {
			return false, ""
		}
		found := false
		for _, e := range ips {
			if m.ipMatches(e, ip) {
				found = true
				if entry == "" {
					entry = e
				}
				break
			}
		}
		if !found {
			return false, ""
		}
	}
	p := t.Port
	if p == 0 {
		p = 443
	}
	if port != "" {
		if !portMatches(port, p) {
			return false, ""
		}
		if entry == "" {
			entry = "порт " + port
		}
	}
	if network != "" {
		if !networkMatches(network, t.UDP) {
			return false, ""
		}
		if entry == "" {
			entry = "протокол " + network
		}
	}
	return true, entry
}

func strList(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return []string{x}
	}
	return nil
}

// ---------- проверка ----------

// Explain определяет, куда пойдёт трафик к цели. geo может быть nil (тогда условия geoip:xx не проверяются).
func (c *Compiled) Explain(t Target, geo GeoLookup) Explanation {
	m := &matcher{geo: geo, unknown: map[string]bool{}}
	port := t.Port
	if port == 0 {
		port = 443
	}
	ex := Explanation{Input: t.Input, Domain: t.Domain, Port: port, Network: map[bool]string{false: "TCP", true: "UDP"}[t.UDP]}
	ips := t.IPs
	for _, ip := range ips {
		ex.IPs = append(ex.IPs, ip.String())
	}
	// при заблокированном IPv6 приложения получают только A-записи: проверяем IPv4 первыми
	if c.IPv6Block && len(ips) > 1 {
		var v4, v6 []netip.Addr
		for _, ip := range ips {
			if ip.Is4() {
				v4 = append(v4, ip)
			} else {
				v6 = append(v6, ip)
			}
		}
		ips = append(v4, v6...)
	}
	if len(ips) > 4 {
		ips = ips[:4]
	}
	list := ips
	if len(list) == 0 {
		list = []netip.Addr{{}}
	}
	for _, ip := range list {
		hasIP := ip.IsValid()
		r := Result{}
		if hasIP {
			r.IP = ip.String()
		}
		r.Xray = c.xrayVerdict(m, t, ip, hasIP)
		if r.Xray.Index > c.Pre && r.Xray.Index > 0 {
			r.Config = c.configVerdict(m, t, ip, hasIP)
		}
		r.Agree = r.Config == nil || r.Config.Outbound == r.Xray.Outbound
		ex.Results = append(ex.Results, r)
	}
	if t.Domain != "" && len(t.IPs) == 0 {
		ex.Notes = append(ex.Notes, "IP-адрес домена не определён (DNS не ответил): правила по IP и по странам не проверены, учтены только правила по имени")
	}
	for e := range m.unknown {
		ex.Notes = append(ex.Notes, "условие "+e+" здесь не проверяется (нужны данные, которых нет в окне); результат может отличаться")
	}
	if m.geoErr != nil {
		ex.Notes = append(ex.Notes, "базы стран не прочитаны: "+m.geoErr.Error())
	}
	if c.IPv6Block {
		ex.Notes = append(ex.Notes, "IPv6 заблокирован: приложения используют только IPv4")
	}
	if c.BlockQUIC && !t.UDP && port == 443 {
		ex.Notes = append(ex.Notes, "QUIC (UDP 443) блокируется отдельным правилом, браузеры сами переходят на обычное соединение")
	}
	return ex
}

func (c *Compiled) xrayVerdict(m *matcher, t Target, ip netip.Addr, hasIP bool) Hit {
	port := t.Port
	if port == 0 {
		port = 443
	}
	for i, r := range c.Rules {
		if tags := strList(r["inboundTag"]); len(tags) > 0 {
			isTun := false
			for _, g := range tags {
				if g == "tun-in" {
					isTun = true
				}
			}
			if !isTun {
				continue
			}
		}
		ok, entry := m.matchCond(strList(r["domain"]), strList(r["ip"]), asString(r["port"]), asString(r["network"]), t, ip, hasIP)
		if !ok {
			continue
		}
		out := asString(r["outboundTag"])
		h := Hit{Outbound: out, Index: i + 1, Entry: entry}
		if i < c.Pre {
			h.Service = describePre(r)
		}
		return h
	}
	return Hit{Outbound: "proxy", Service: "ни одно правило не сработало"}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func describePre(r map[string]any) string {
	switch {
	case asString(r["outboundTag"]) == TagDNSOut:
		return "DNS-запрос обрабатывает сам Xray"
	case len(strList(r["ip"])) == 1 && strList(r["ip"])[0] == "geoip:private":
		return "частные адреса (локальная сеть) — всегда напрямую"
	case len(strList(r["ip"])) == 1 && strList(r["ip"])[0] == "::/0":
		return "IPv6 заблокирован настройкой"
	case asString(r["network"]) == "udp" && asString(r["port"]) == "443":
		return "QUIC (UDP 443) заблокирован настройкой"
	case asString(r["outboundTag"]) == TagDirect:
		return "исключение из раздела [General] (skip-proxy, bypass-tun) — напрямую"
	}
	return "служебное правило"
}

// configVerdict ищет первую подходящую строку исходного конфига.
func (c *Compiled) configVerdict(m *matcher, t Target, ip netip.Addr, hasIP bool) *Hit {
	if c.src == nil {
		return nil
	}
	comp := &compiler{cfg: c.src, sets: c.srcSets, opt: c.opt, noted: map[string]bool{}}
	check := func(r *Rule, tag string) *Hit {
		conds, reason := comp.toDNF(r)
		if reason != "" {
			return nil
		}
		for _, cd := range conds {
			if ok, entry := m.matchCond(cd.domain, cd.ip, cd.port, cd.network, t, ip, hasIP); ok {
				text := r.Raw
				if text == "" {
					text = r.Type + "," + r.Value
				}
				return &Hit{Outbound: tag, Entry: entry, Line: r.Line, Text: text, Source: r.Source}
			}
		}
		return nil
	}
	for _, r := range c.src.Rules {
		switch r.Type {
		case "FINAL":
			tag, _ := comp.policy(r.Policy)
			return &Hit{Outbound: tag, Line: r.Line, Text: r.Raw, Entry: "FINAL — всё остальное"}
		case "RULE-SET", "DOMAIN-SET":
			set := c.srcSets[r.Type+" "+r.Value]
			if set == nil {
				continue
			}
			tag, _ := comp.policy(r.Policy)
			for _, e := range set.Rules {
				if h := check(e, tag); h != nil {
					if h.Source == "" {
						h.Source = "список из строки " + strconv.Itoa(r.Line)
					}
					return h
				}
			}
		default:
			tag, _ := comp.policy(r.Policy)
			if h := check(r, tag); h != nil {
				return h
			}
		}
	}
	return &Hit{Outbound: TagProxy, Entry: "в конфиге нет FINAL — остальной трафик через PROXY"}
}

// Label — как назвать выход по-русски.
func Label(outbound string) string {
	switch outbound {
	case TagProxy:
		return "через VPN"
	case TagDirect:
		return "напрямую, мимо VPN"
	case TagBlock:
		return "блокируется"
	case TagDNSOut:
		return "обрабатывается DNS-модулем"
	}
	return outbound
}

// Text — готовое описание для окна и командной строки.
func (e Explanation) Text() string {
	var b strings.Builder
	what := e.Input
	if e.Domain != "" {
		what = e.Domain
	}
	fmt.Fprintf(&b, "%s, порт %d (%s)\n", what, e.Port, e.Network)
	if e.Domain != "" && len(e.IPs) > 0 {
		fmt.Fprintf(&b, "Адреса: %s\n", strings.Join(e.IPs, ", "))
	}
	for i, r := range e.Results {
		if i > 0 && r.Xray.Outbound == e.Results[0].Xray.Outbound && r.Xray.Index == e.Results[0].Xray.Index {
			continue // тот же результат для другого адреса — не повторяем
		}
		head := ""
		if r.IP != "" && len(e.Results) > 1 {
			head = r.IP + ": "
		}
		fmt.Fprintf(&b, "\n%sИтог: %s\n", head, strings.ToUpper(Label(r.Xray.Outbound)))
		if r.Xray.Service != "" {
			fmt.Fprintf(&b, "Причина: %s (правило Xray №%d)\n", r.Xray.Service, r.Xray.Index)
		} else {
			fmt.Fprintf(&b, "Правило Xray №%d: %s → %s\n", r.Xray.Index, r.Xray.Entry, r.Xray.Outbound)
		}
		if r.Config != nil {
			src := "основной конфиг"
			if r.Config.Source != "" {
				src = r.Config.Source
			}
			fmt.Fprintf(&b, "Строка %d (%s): %s\n", r.Config.Line, src, r.Config.Text)
			if !r.Agree {
				fmt.Fprintf(&b, "ВНИМАНИЕ: по конфигу трафик должен идти %s, а Xray выполняет иначе — сообщите об этой ошибке\n", Label(r.Config.Outbound))
			}
		}
	}
	for _, n := range e.Notes {
		b.WriteString("\n• " + n)
	}
	return strings.TrimRight(b.String(), "\n")
}

// ---------- базы стран ----------

// LoadGeoIP возвращает проверку принадлежности адреса стране по geoip.dat (формат protobuf GeoIPList).
// Файл читается один раз, страны разбираются по требованию.
func LoadGeoIP(path string) GeoLookup {
	var data []byte
	var loadErr error
	loaded := false
	cache := map[string][]netip.Prefix{}
	return func(code string, ip netip.Addr) (bool, error) {
		if !loaded {
			data, loadErr = os.ReadFile(path)
			loaded = true
		}
		if loadErr != nil {
			return false, loadErr
		}
		pfx, ok := cache[code]
		if !ok {
			var err error
			pfx, err = geoipPrefixes(data, code)
			if err != nil {
				return false, err
			}
			cache[code] = pfx
		}
		for _, p := range pfx {
			if p.Contains(ip) {
				return true, nil
			}
		}
		return false, nil
	}
}

func geoipPrefixes(data []byte, code string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	pos := 0
	for pos < len(data) {
		tag, n := uvarint(data[pos:])
		if n == 0 {
			return nil, errors.New("geoip.dat повреждён")
		}
		pos += n
		switch tag & 7 {
		case 2:
			l, n := uvarint(data[pos:])
			if n == 0 || pos+n+int(l) > len(data) {
				return nil, errors.New("geoip.dat повреждён")
			}
			pos += n
			msg := data[pos : pos+int(l)]
			pos += int(l)
			if tag>>3 == 1 && strings.EqualFold(firstString(msg), code) {
				out = append(out, parseCIDRs(msg)...)
			}
		case 0:
			_, n := uvarint(data[pos:])
			if n == 0 {
				return nil, errors.New("geoip.dat повреждён")
			}
			pos += n
		case 1:
			pos += 8
		case 5:
			pos += 4
		default:
			return nil, errors.New("geoip.dat: неизвестный формат")
		}
	}
	return out, nil
}

// parseCIDRs читает повторяющееся поле cidr (2) сообщения GeoIP: CIDR { bytes ip = 1; uint32 prefix = 2 }.
func parseCIDRs(msg []byte) []netip.Prefix {
	var out []netip.Prefix
	pos := 0
	for pos < len(msg) {
		tag, n := uvarint(msg[pos:])
		if n == 0 {
			return out
		}
		pos += n
		switch tag & 7 {
		case 2:
			l, n := uvarint(msg[pos:])
			if n == 0 || pos+n+int(l) > len(msg) {
				return out
			}
			pos += n
			body := msg[pos : pos+int(l)]
			pos += int(l)
			if tag>>3 == 2 {
				if p, ok := parseCIDR(body); ok {
					out = append(out, p)
				}
			}
		case 0:
			_, n := uvarint(msg[pos:])
			if n == 0 {
				return out
			}
			pos += n
		case 1:
			pos += 8
		case 5:
			pos += 4
		default:
			return out
		}
	}
	return out
}

func parseCIDR(b []byte) (netip.Prefix, bool) {
	var ipb []byte
	prefix := 0
	pos := 0
	for pos < len(b) {
		tag, n := uvarint(b[pos:])
		if n == 0 {
			return netip.Prefix{}, false
		}
		pos += n
		switch tag & 7 {
		case 2:
			l, n := uvarint(b[pos:])
			if n == 0 || pos+n+int(l) > len(b) {
				return netip.Prefix{}, false
			}
			pos += n
			if tag>>3 == 1 {
				ipb = b[pos : pos+int(l)]
			}
			pos += int(l)
		case 0:
			v, n := uvarint(b[pos:])
			if n == 0 {
				return netip.Prefix{}, false
			}
			pos += n
			if tag>>3 == 2 {
				prefix = int(v)
			}
		default:
			return netip.Prefix{}, false
		}
	}
	addr, ok := netip.AddrFromSlice(ipb)
	if !ok || prefix > addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, prefix), true
}
