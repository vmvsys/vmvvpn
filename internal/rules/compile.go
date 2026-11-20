package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

var errNotShadowrocket = fmt.Errorf("это не конфиг Shadowrocket: не найдено ни одного раздела ([General], [Rule] …)")

// Теги выходов и входов в конфиге Xray.
const (
	TagProxy       = "proxy"
	TagDirect      = "direct"
	TagBlock       = "block"
	TagDNSOut      = "dns-out"
	TagDNSInternal = "dns-internal"
)

// Options — параметры компиляции.
type Options struct {
	TunTag      string // тег TUN-входа, по умолчанию "tun-in"
	IPv6Block   bool   // значение по умолчанию из настроек, если в конфиге нет ipv6 =
	BlockQUIC   bool   // значение по умолчанию из настроек, если в конфиге нет block-quic =
	FallbackDNS []string
	// GeoIPKnown проверяет код страны по geoip.dat; nil — принимать любые.
	GeoIPKnown func(code string) bool
}

// Compiled — результат: правила маршрутизации Xray, DNS и отчёт.
type Compiled struct {
	Rules     []map[string]any `json:"rules"`
	DNS       map[string]any   `json:"dns,omitempty"`
	DNSHijack bool             `json:"dns_hijack"`
	IPv6Block bool             `json:"ipv6_block"`
	BlockQUIC bool             `json:"block_quic"`
	Final     string           `json:"final"`
	Hash      string           `json:"hash"`
	Report    Report           `json:"-"`

	// DirectDNS — включён dns-direct-system: домены правил DIRECT (DirectDomains) разрешаются DNS провайдера напрямую.
	// Сами серверы известны только на компьютере, поэтому подставляются при сборке конфига (xcfg.Params.DirectDNS).
	DirectDNS     bool     `json:"direct_dns"`
	DirectDomains []string `json:"-"`

	// Для проверки правил (Explain): сколько служебных правил стоит перед пользовательскими и исходные данные.
	Pre     int `json:"-"`
	src     *Config
	srcSets map[string]*Set
	opt     Options
}

// cond — одно условие Xray (поля внутри правила соединяются по И, значения внутри поля — по ИЛИ).
type cond struct {
	domain  []string
	ip      []string
	port    string
	sport   string
	network string
}

func (c cond) fieldKind() string {
	n := 0
	k := ""
	if len(c.domain) > 0 {
		n++
		k = "domain"
	}
	if len(c.ip) > 0 {
		n++
		k = "ip"
	}
	if c.port != "" {
		n++
		k = "port"
	}
	if c.sport != "" {
		n++
		k = "sport"
	}
	if c.network != "" {
		n++
		k = "network"
	}
	if n == 1 {
		return k
	}
	return ""
}

func andCond(a, b cond) (cond, bool) {
	out := a
	if len(b.domain) > 0 {
		if len(out.domain) > 0 {
			return cond{}, false
		}
		out.domain = b.domain
	}
	if len(b.ip) > 0 {
		if len(out.ip) > 0 {
			return cond{}, false
		}
		out.ip = b.ip
	}
	for _, p := range []struct {
		dst *string
		v   string
	}{{&out.port, b.port}, {&out.sport, b.sport}, {&out.network, b.network}} {
		if p.v == "" {
			continue
		}
		if *p.dst != "" && *p.dst != p.v {
			return cond{}, false
		}
		*p.dst = p.v
	}
	return out, true
}

type xr struct {
	tag string
	c   cond
}

type compiler struct {
	cfg    *Config
	sets   map[string]*Set
	opt    Options
	rep    Report
	out    []xr
	run    runState
	noted  map[string]bool
	final  string
	hijack bool

	directDomains []string // условия по домену правил DIRECT (для DNS провайдера, dns-direct-system)
	directSeen    map[string]bool
}

var portRe = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?$`)

// Compile превращает разобранный конфиг и загруженные списки в правила Xray.
func Compile(cfg *Config, sets map[string]*Set, opt Options) (*Compiled, error) {
	if opt.TunTag == "" {
		opt.TunTag = "tun-in"
	}
	c := &compiler{cfg: cfg, sets: sets, opt: opt, noted: map[string]bool{}}
	for _, i := range cfg.Issues {
		c.rep.add(i)
	}
	if !cfg.Recognized {
		return nil, errNotShadowrocket
	}
	if len(cfg.Rules) == 0 {
		return nil, fmt.Errorf("в конфиге нет ни одного правила в разделе [Rule]")
	}

	gen := c.general()
	pre := c.preRules(gen)
	preN := len(pre)

	// пользовательские правила — строго по порядку
	c.final = TagProxy
	finalSeen := false
	for _, r := range cfg.Rules {
		if finalSeen {
			c.rep.add(Issue{Kind: IssueSkipped, Line: r.Line, Text: r.Raw, Reason: "правило после FINAL не используется"})
			continue
		}
		switch r.Type {
		case "FINAL":
			if tag, ok := c.policy(r.Policy); ok {
				c.final = tag
			}
			finalSeen = true
			c.rep.Applied++
		case "RULE-SET", "DOMAIN-SET":
			c.expandSet(r)
		default:
			c.addRule(r, r.Policy, true)
		}
	}
	if !finalSeen {
		c.rep.note("в конфиге нет FINAL — остальной трафик идёт через PROXY")
	}

	rules := append(pre, c.flush()...)
	rules = append(rules, map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": c.final})

	res := &Compiled{Rules: rules, DNSHijack: gen.hijack, IPv6Block: gen.ipv6Block, BlockQUIC: gen.blockQUIC, Final: c.final,
		Pre: preN, src: cfg, srcSets: sets, opt: opt}
	res.DNS = gen.dns
	if gen.directDNS {
		res.DirectDNS = true
		c.addDirectDomains(gen.directDomains())
		res.DirectDomains = c.directDomains
	}
	for ref, s := range sets {
		_ = ref
		for _, i := range s.Issues {
			c.rep.add(i)
		}
		url := ""
		if len(s.Rules) > 0 {
			url = s.Rules[0].Source
		}
		c.rep.Sets = append(c.rep.Sets, SetInfo{URL: url, Kind: s.Kind, Entries: len(s.Rules), Cached: s.Cached})
	}
	res.Report = c.rep
	b, _ := json.Marshal(struct {
		R []map[string]any
		D map[string]any
		H bool
	}{res.Rules, res.DNS, res.DNSHijack})
	h := sha256.Sum256(b)
	res.Hash = hex.EncodeToString(h[:])
	return res, nil
}

// ---------- политики ----------

// policy переводит имя политики в тег выхода Xray.
func (c *compiler) policy(name string) (string, bool) {
	return c.resolvePolicy(name, map[string]bool{})
}

func (c *compiler) resolvePolicy(name string, seen map[string]bool) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "PROXY":
		return TagProxy, true
	case "DIRECT":
		return TagDirect, true
	case "REJECT", "REJECT-DROP", "REJECT-NO-DROP", "REJECT-TINYGIF", "REJECT-DICT", "REJECT-ARRAY":
		return TagBlock, true
	}
	key := strings.ToLower(strings.TrimSpace(name))
	g := c.cfg.Groups[key]
	if g == nil {
		if !c.noted["unk:"+key] {
			c.noted["unk:"+key] = true
			c.rep.Approx++
			c.rep.note("политика «%s» не найдена в конфиге — использован PROXY", name)
		}
		return TagProxy, true
	}
	if seen[key] {
		return TagProxy, true
	}
	seen[key] = true
	if !c.noted["grp:"+key] {
		c.noted["grp:"+key] = true
		c.rep.Approx++
		c.rep.note("группа «%s» (%s, строка %d) упрощена: Xray не выбирает узлы по группам, применяется текущий сервер", g.Name, g.Type, g.Line)
	}
	if g.Type == "select" && len(g.Items) > 0 {
		first := strings.ToUpper(g.Items[0])
		if first == "DIRECT" || strings.HasPrefix(first, "REJECT") {
			return c.resolvePolicy(g.Items[0], seen)
		}
		if first != "PROXY" {
			if g2 := c.cfg.Groups[strings.ToLower(g.Items[0])]; g2 != nil {
				return c.resolvePolicy(g.Items[0], seen)
			}
		}
	}
	return TagProxy, true
}

// ---------- правила ----------

func (c *compiler) issue(r *Rule, kind IssueKind, reason string) {
	text := r.Raw
	if text == "" {
		text = r.Type + "," + r.Value
	}
	c.rep.add(Issue{Kind: kind, Source: r.Source, Line: r.Line, Text: text, Reason: reason})
}

func (c *compiler) addRule(r *Rule, policy string, count bool) {
	tag, _ := c.policy(policy)
	conds, reason := c.toDNF(r)
	if reason != "" {
		c.issue(r, IssueSkipped, reason)
		return
	}
	for _, cd := range conds {
		c.emit(tag, cd)
	}
	if r.Approx != "" {
		c.rep.add(Issue{Kind: IssueApprox, Source: r.Source, Line: r.Line, Text: r.Raw, Reason: r.Approx})
	} else if count {
		c.rep.Applied++
	}
}

func (c *compiler) addDirectDomains(list []string) {
	if c.directSeen == nil {
		c.directSeen = map[string]bool{}
	}
	for _, d := range list {
		if !c.directSeen[d] {
			c.directSeen[d] = true
			c.directDomains = append(c.directDomains, d)
		}
	}
}

func (c *compiler) expandSet(r *Rule) {
	set := c.sets[r.Type+" "+r.Value]
	if set == nil {
		c.issue(r, IssueSkipped, "список не загружен")
		return
	}
	tag, _ := c.policy(r.Policy)
	for _, e := range set.Rules {
		conds, reason := c.toDNF(e)
		if reason != "" {
			c.issue(e, IssueSkipped, reason)
			continue
		}
		for _, cd := range conds {
			c.emit(tag, cd)
		}
		c.rep.Applied++
	}
	c.rep.Applied++ // сама строка RULE-SET
}

// toDNF переводит правило в список условий (ИЛИ из И). Вторым значением — причина отказа.
func (c *compiler) toDNF(r *Rule) ([]cond, string) {
	switch r.Type {
	case "AND":
		acc := []cond{{}}
		for _, s := range r.Sub {
			sc, reason := c.toDNF(s)
			if reason != "" {
				return nil, reason
			}
			var next []cond
			for _, a := range acc {
				for _, b := range sc {
					m, ok := andCond(a, b)
					if !ok {
						return nil, "AND с двумя условиями одного вида (например, два домена) Xray не поддерживает"
					}
					next = append(next, m)
				}
			}
			if len(next) > 256 {
				return nil, "слишком сложное логическое правило"
			}
			acc = next
		}
		return acc, ""
	case "OR":
		var all []cond
		for _, s := range r.Sub {
			sc, reason := c.toDNF(s)
			if reason != "" {
				return nil, reason
			}
			all = append(all, sc...)
		}
		if len(all) > 256 {
			return nil, "слишком сложное логическое правило"
		}
		return all, ""
	case "NOT":
		return nil, "NOT (отрицание) в маршрутизации Xray невозможно"
	}
	return c.simpleCond(r)
}

func (c *compiler) simpleCond(r *Rule) ([]cond, string) {
	v := strings.TrimSpace(r.Value)
	switch r.Type {
	case "DOMAIN":
		return []cond{{domain: []string{"full:" + strings.ToLower(v)}}}, ""
	case "DOMAIN-SUFFIX":
		return []cond{{domain: []string{"domain:" + strings.TrimPrefix(strings.ToLower(v), ".")}}}, ""
	case "DOMAIN-KEYWORD":
		kw := strings.ToLower(v)
		if strings.Contains(kw, ":") {
			kw = "regexp:" + regexp.QuoteMeta(kw)
		}
		return []cond{{domain: []string{kw}}}, ""
	case "IP-CIDR", "IP-CIDR6":
		p, err := netip.ParsePrefix(v)
		if err != nil {
			a, err2 := netip.ParseAddr(v)
			if err2 != nil {
				return nil, "некорректный адрес или сеть: " + v
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		return []cond{{ip: []string{p.Masked().String()}}}, ""
	case "GEOIP":
		code := strings.ToLower(v)
		if code == "lan" || code == "private" {
			return []cond{{ip: []string{"geoip:private"}}}, ""
		}
		if len(code) < 2 || len(code) > 20 {
			return nil, "некорректный код страны: " + v
		}
		if c.opt.GeoIPKnown != nil && !c.opt.GeoIPKnown(code) {
			return nil, "в geoip.dat нет страны " + strings.ToUpper(v)
		}
		return []cond{{ip: []string{"geoip:" + code}}}, ""
	case "DST-PORT", "DEST-PORT":
		if !portRe.MatchString(v) {
			return nil, "некорректный порт: " + v
		}
		return []cond{{port: v}}, ""
	case "SRC-PORT":
		if !portRe.MatchString(v) {
			return nil, "некорректный порт: " + v
		}
		return []cond{{sport: v}}, ""
	case "PROTOCOL":
		switch strings.ToUpper(v) {
		case "TCP":
			return []cond{{network: "tcp"}}, ""
		case "UDP":
			return []cond{{network: "udp"}}, ""
		}
		return nil, "протокол " + v + " Xray по правилам не различает (только TCP и UDP)"
	case "IP-ASN":
		return nil, "IP-ASN: в поставке Xray нет базы автономных систем"
	case "USER-AGENT", "URL-REGEX":
		return nil, r.Type + " работает только с расшифровкой HTTPS (MITM), в Xray невозможно"
	case "PROCESS-NAME":
		return nil, "правила по имени программы Xray не поддерживает"
	case "SRC-IP-CIDR", "SRC-IP", "SRC-IP-ASN":
		return nil, "адрес источника при работе через TUN не имеет смысла"
	case "RULE-SET", "DOMAIN-SET":
		return nil, "вложенные списки внутри логических правил не поддерживаются"
	case "FINAL":
		return nil, "FINAL допустим только отдельной строкой"
	}
	return nil, "тип правила " + r.Type + " не поддерживается"
}

// emit добавляет условие. Подряд идущие правила с одной политикой образуют «серию»: внутри серии
// порядок не важен (любое совпадение даёт один и тот же результат), поэтому все одиночные домены
// и все одиночные IP серии собираются в по одному правилу Xray. Границы серий (смена политики) сохраняются.
func (c *compiler) emit(tag string, cd cond) {
	if tag == TagDirect && len(cd.domain) > 0 && len(cd.ip) == 0 && cd.port == "" && cd.sport == "" && cd.network == "" {
		c.addDirectDomains(cd.domain)
	}
	if c.run.active && c.run.tag != tag {
		c.endRun()
	}
	if !c.run.active {
		c.run = runState{active: true, tag: tag, seenD: map[string]bool{}, seenI: map[string]bool{}}
	}
	switch cd.fieldKind() {
	case "domain":
		c.run.domain = appendUnique(c.run.domain, cd.domain, c.run.seenD)
	case "ip":
		c.run.ip = appendUnique(c.run.ip, cd.ip, c.run.seenI)
	default:
		c.run.other = append(c.run.other, cd)
	}
}

type runState struct {
	active       bool
	tag          string
	domain, ip   []string
	other        []cond
	seenD, seenI map[string]bool
}

func (c *compiler) endRun() {
	r := c.run
	if len(r.domain) > 0 {
		c.out = append(c.out, xr{tag: r.tag, c: cond{domain: r.domain}})
	}
	if len(r.ip) > 0 {
		c.out = append(c.out, xr{tag: r.tag, c: cond{ip: r.ip}})
	}
	for _, o := range r.other {
		c.out = append(c.out, xr{tag: r.tag, c: o})
	}
	c.run = runState{}
}

func appendUnique(dst, add []string, seen map[string]bool) []string {
	for _, v := range add {
		if !seen[v] {
			seen[v] = true
			dst = append(dst, v)
		}
	}
	return dst
}

func (c *compiler) flush() []map[string]any {
	if c.run.active {
		c.endRun()
	}
	out := make([]map[string]any, 0, len(c.out))
	for _, e := range c.out {
		out = append(out, xrayRule(e.tag, e.c))
	}
	return out
}

func xrayRule(tag string, cd cond) map[string]any {
	m := map[string]any{"type": "field", "outboundTag": tag}
	if len(cd.domain) > 0 {
		m["domain"] = cd.domain
	}
	if len(cd.ip) > 0 {
		m["ip"] = cd.ip
	}
	if cd.port != "" {
		m["port"] = cd.port
	}
	if cd.sport != "" {
		m["sourcePort"] = cd.sport
	}
	if cd.network != "" {
		m["network"] = cd.network
	}
	return m
}

// ---------- [General] и [Host] ----------

type generalResult struct {
	hijack    bool
	hijackIPs []string // пусто — перехватывать весь порт 53
	ipv6Block bool
	blockQUIC bool
	directDNS bool   // dns-direct-system = true
	direct    []cond // skip-proxy, tun-excluded-routes
	dns       map[string]any
}

var boolTrue = map[string]bool{"true": true, "1": true, "yes": true, "on": true}

// notNeededGeneral — ключи [General], которые в Xray переносить не нужно: они касаются iOS или сетевого стека
// Shadowrocket (fake-IP DNS, повторное использование соединений и т. п.). В отчёте они значатся как «не требуется».
var notNeededGeneral = map[string]string{
	"bypass-system":                      "параметр iOS; на Windows неприменим",
	"private-ip-answer":                  "связано с fake-IP DNS Shadowrocket; VMVVPN его не использует",
	"always-real-ip":                     "нужен только при fake-IP DNS Shadowrocket; VMVVPN его не использует",
	"prefer-ipv6":                        "IPv6 в VMVVPN управляется настройкой «Отключить IPv6»",
	"icmp-auto-reply":                    "ответ на ping делает Shadowrocket, не Xray",
	"udp-policy-not-supported-behaviour": "в Xray UDP поддерживается всеми выходами",
	"tun-included-routes":                "маршруты TUN задаёт сам VMVVPN",
	"update-url":                         "обновление идёт по ссылке, указанной в VMVVPN",
	"loglevel":                           "уровень журнала задаётся в настройках VMVVPN",
	"proxy-test-url":                     "проверку живости делает VMVVPN",
	"tcp-connection-reuse":               "параметр сетевого стека Shadowrocket",
	"tcp-fast-open":                      "параметр сетевого стека Shadowrocket",
	"udp":                                "UDP через VLESS работает всегда",
	"dns-cache-ttl":                      "кэш DNS у Xray работает сам",
	"dns-prefetch":                       "параметр DNS Shadowrocket",
	"happy-eyeballs-timeout":             "параметр сетевого стека Shadowrocket",
}

// unsupportedGeneral — ключи [General], у которых нет честного аналога в Xray.
var unsupportedGeneral = map[string]string{
	"always-reject-url-rewrite": "блокировка по адресу (URL Rewrite) без расшифровки HTTPS невозможна",
	"stun-response-ip":          "подмена ответов STUN не поддерживается",
	"stun-response-ipv6":        "подмена ответов STUN не поддерживается",
	"dns-direct-fallback-proxy": "связано с DNS Shadowrocket",
	"include":                   "подключение других конфигов не поддерживается",
}

func (c *compiler) general() generalResult {
	g := generalResult{ipv6Block: c.opt.IPv6Block, blockQUIC: c.opt.BlockQUIC}
	keys := make([]string, 0, len(c.cfg.General))
	for k := range c.cfg.General {
		keys = append(keys, k)
	}
	sort.Strings(keys) // порядок обхода map случаен, а от него зависит хэш правил
	for _, key := range keys {
		kv := c.cfg.General[key]
		line := kv.Line
		text := key + " = " + kv.Value
		skip := func(reason string) {
			c.rep.add(Issue{Kind: IssueSkipped, Line: line, Text: text, Reason: reason})
		}
		switch key {
		case "ipv6":
			// Настройка VMVVPN «Отключить IPv6» сильнее конфига: в Windows IPv6 через TUN на многих сетях
			// «подключается», а затем рвётся (прямого IPv6 у провайдера нет), и сайты с AAAA-записями не открываются.
			cfgBlock := !boolTrue[strings.ToLower(kv.Value)]
			g.ipv6Block = c.opt.IPv6Block || cfgBlock
			if c.opt.IPv6Block && !cfgBlock {
				c.rep.Approx++
				c.rep.note("ipv6 = true в конфиге перекрыт настройкой «Отключить IPv6» (она включена): IPv6 блокируется, приложения используют IPv4")
			}
			c.rep.Applied++
		case "block-quic":
			v := strings.ToLower(kv.Value)
			g.blockQUIC = v != "off" && v != "false" && v != "0" && v != "no" && v != ""
			if v == "per-protocol" || v == "all-proxy" {
				c.rep.Approx++
				c.rep.note("block-quic = %s: блокируется весь UDP/443 (QUIC), браузеры сами переходят на TCP", v)
			}
			c.rep.Applied++
		case "skip-proxy":
			for _, item := range splitList(kv.Value) {
				if cd, ok := hostOrNet(item); ok {
					g.direct = append(g.direct, cd)
				} else {
					skip("не удалось разобрать «" + item + "»")
				}
			}
			c.rep.Applied++
		case "tun-excluded-routes", "bypass-tun":
			for _, item := range splitList(kv.Value) {
				p, err := netip.ParsePrefix(item)
				if err != nil {
					skip("не удалось разобрать «" + item + "»")
					continue
				}
				g.direct = append(g.direct, cond{ip: []string{p.Masked().String()}})
			}
			c.rep.Applied++
		case "hijack-dns":
			g.hijack = true
			for _, item := range splitList(kv.Value) {
				if strings.HasPrefix(item, ":") || item == "" {
					continue
				}
				host := item
				if i := strings.LastIndex(item, ":"); i > 0 && !strings.Contains(item[:i], ":") {
					host = item[:i]
				}
				if _, err := netip.ParseAddr(host); err == nil {
					g.hijackIPs = append(g.hijackIPs, host)
				}
			}
			c.rep.Applied++
		case "dns-server", "fallback-dns-server":
			// разбирается ниже вместе с [Host]
		case "dns-direct-system":
			// DIRECT-домены разрешаются DNS провайдера напрямую, а не через VPN (см. buildDNS и xcfg.DirectDNS)
			g.directDNS = boolTrue[strings.ToLower(kv.Value)]
			c.rep.Applied++
		case "dns-fallback-to-system", "dns-fallback-system":
			// резервного перехода на системный DNS в VMVVPN нет по построению: DNS-запросы обрабатывает Xray
			c.rep.Applied++
		default:
			if reason, ok := notNeededGeneral[key]; ok {
				c.rep.add(Issue{Kind: IssueNoop, Line: line, Text: text, Reason: reason})
			} else if reason, ok := unsupportedGeneral[key]; ok {
				skip(reason)
			} else {
				skip("ключ не поддерживается")
			}
		}
	}
	g.dns = c.buildDNS(&g)
	return g
}

// directDomains — домены из skip-proxy (они тоже идут напрямую).
func (g generalResult) directDomains() []string {
	var out []string
	for _, d := range g.direct {
		out = append(out, d.domain...)
	}
	return out
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// hostOrNet разбирает элемент skip-proxy: сеть, IP, «*.example.com», «localhost», домен.
func hostOrNet(item string) (cond, bool) {
	item = strings.ToLower(strings.TrimSpace(item))
	if p, err := netip.ParsePrefix(item); err == nil {
		return cond{ip: []string{p.Masked().String()}}, true
	}
	if a, err := netip.ParseAddr(item); err == nil {
		return cond{ip: []string{netip.PrefixFrom(a, a.BitLen()).String()}}, true
	}
	switch {
	case strings.HasPrefix(item, "*."):
		return cond{domain: []string{"domain:" + item[2:]}}, true
	case strings.HasPrefix(item, "."):
		return cond{domain: []string{"domain:" + item[1:]}}, true
	case strings.Contains(item, "*"):
		return cond{}, false
	case item != "":
		return cond{domain: []string{"full:" + item}}, true
	}
	return cond{}, false
}

// dnsServer переводит запись dns-server Shadowrocket в запись Xray. Второе значение — причина отказа.
func dnsServer(s string) (any, string) {
	l := strings.ToLower(s)
	switch {
	case l == "system" || l == "":
		return nil, "системный DNS не используется"
	case strings.HasPrefix(l, "https://"):
		return s, ""
	case strings.HasPrefix(l, "tls://"), strings.HasPrefix(l, "quic://"), strings.HasPrefix(l, "h3://"), strings.HasPrefix(l, "tcp://"):
		return nil, "DNS-over-TLS/QUIC в таком виде Xray не поддерживает"
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return s, ""
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return map[string]any{"address": ap.Addr().String(), "port": int(ap.Port())}, ""
	}
	return nil, "не удалось разобрать адрес DNS"
}

func (c *compiler) buildDNS(g *generalResult) map[string]any {
	var servers []any
	var scoped []any
	hosts := map[string]any{}
	seenSrv := map[string]bool{}
	add := func(dst *[]any, s any) {
		key, _ := json.Marshal(s)
		if !seenSrv[string(key)] {
			seenSrv[string(key)] = true
			*dst = append(*dst, s)
		}
	}

	for _, key := range []string{"dns-server", "fallback-dns-server"} {
		kv, ok := c.cfg.General[key]
		if !ok {
			continue
		}
		var dropped []string
		for _, item := range splitList(kv.Value) {
			srv, _ := dnsServer(item)
			if srv == nil {
				if item != "system" {
					dropped = append(dropped, item)
				}
				continue
			}
			add(&servers, srv)
		}
		if len(dropped) > 0 {
			c.rep.add(Issue{Kind: IssueApprox, Line: kv.Line, Text: key + " = " + kv.Value,
				Reason: "пропущены записи: " + strings.Join(dropped, ", ") + " (Xray не поддерживает DNS-over-TLS/QUIC в таком виде)"})
		}
		if key == "dns-server" {
			c.rep.Applied++
		} else {
			c.rep.Approx++
			c.rep.note("fallback-dns-server добавлен в конец списка DNS-серверов")
		}
	}

	for _, h := range c.cfg.Hosts {
		pat := strings.ToLower(strings.TrimSpace(h.Pattern))
		val := strings.TrimSpace(h.Value)
		var key string
		switch {
		case strings.HasPrefix(pat, "*."):
			key = "domain:" + pat[2:]
		case strings.Contains(pat, "*"):
			c.rep.add(Issue{Kind: IssueSkipped, Line: h.Line, Text: h.Pattern + " = " + h.Value, Reason: "шаблон с * внутри имени не поддерживается"})
			continue
		default:
			key = "full:" + pat
		}
		if strings.HasPrefix(strings.ToLower(val), "server:") {
			srv, reason := dnsServer(strings.TrimSpace(val[7:]))
			if srv == nil {
				c.rep.add(Issue{Kind: IssueSkipped, Line: h.Line, Text: h.Pattern + " = " + h.Value, Reason: reason})
				continue
			}
			dom := strings.TrimPrefix(key, "full:")
			dom = "domain:" + strings.TrimPrefix(dom, "domain:")
			if key[:5] == "full:" {
				dom = key
			}
			entry := map[string]any{"domains": []string{dom}}
			switch s := srv.(type) {
			case string:
				entry["address"] = s
			case map[string]any:
				for k, v := range s {
					entry[k] = v
				}
			}
			add(&scoped, entry)
			c.rep.Applied++
			continue
		}
		var vals []string
		for _, v := range splitList(val) {
			vals = append(vals, v)
		}
		if len(vals) == 0 {
			c.rep.add(Issue{Kind: IssueSkipped, Line: h.Line, Text: h.Pattern + " = " + h.Value, Reason: "пустое значение"})
			continue
		}
		if len(vals) == 1 {
			hosts[key] = vals[0]
		} else {
			hosts[key] = vals
		}
		c.rep.Applied++
	}

	// [Host] только с адресами петли (localhost = 127.0.0.1) не должен перехватывать DNS всей системы
	nontrivial := len(scoped) > 0
	for k := range hosts {
		if k != "full:localhost" {
			nontrivial = true
		}
	}
	// пока IPv6 заблокирован, DNS-запросы обрабатывает Xray и не отдаёт приложениям AAAA-записи (иначе они
	// сначала пробуют IPv6, получают блокировку после «успешного» подключения и не переходят на IPv4)
	wanted := g.hijack || nontrivial || len(servers) > 0 || g.ipv6Block || g.directDNS
	if !wanted {
		return nil
	}
	// [Host] и dns-server действуют только если запросы приложений обрабатывает сам Xray
	if !g.hijack {
		g.hijack = true
		if g.directDNS {
			c.rep.note("DNS-запросы (порт 53) обрабатывает Xray: домены правил DIRECT разрешаются DNS провайдера напрямую (dns-direct-system), остальные — через VPN")
		} else if nontrivial || len(servers) > 0 {
			c.rep.note("DNS-запросы (порт 53) перенаправлены в DNS-модуль Xray, чтобы действовали dns-server и [Host]")
		} else {
			c.rep.note("DNS-запросы (порт 53) обрабатывает Xray без ответов AAAA: IPv6 заблокирован, приложения сразу используют IPv4")
		}
	}
	for _, f := range c.opt.FallbackDNS {
		add(&servers, f)
	}
	if len(servers) == 0 {
		add(&servers, "1.1.1.1")
	}
	dns := map[string]any{
		"servers": append(scoped, servers...),
		"tag":     TagDNSInternal,
	}
	if len(hosts) > 0 {
		dns["hosts"] = hosts
	}
	if g.ipv6Block {
		dns["queryStrategy"] = "UseIPv4"
	}
	return dns
}

// preRules — правила, которые стоят перед пользовательскими.
func (c *compiler) preRules(g generalResult) []map[string]any {
	var r []map[string]any
	if g.hijack {
		hij := map[string]any{"type": "field", "inboundTag": []string{c.opt.TunTag}, "port": "53", "outboundTag": TagDNSOut}
		if len(g.hijackIPs) > 0 {
			hij["ip"] = g.hijackIPs
		}
		r = append(r, hij)
	}
	r = append(r, map[string]any{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": TagDirect})
	if g.hijack {
		// запросы самого DNS-модуля Xray идут через VPN: провайдер не видит и не подменяет имена
		r = append(r, map[string]any{"type": "field", "inboundTag": []string{TagDNSInternal}, "outboundTag": TagProxy})
	}
	var dom, ips []string
	for _, d := range g.direct {
		dom = append(dom, d.domain...)
		ips = append(ips, d.ip...)
	}
	if len(ips) > 0 {
		r = append(r, map[string]any{"type": "field", "ip": uniq(ips), "outboundTag": TagDirect})
	}
	if len(dom) > 0 {
		r = append(r, map[string]any{"type": "field", "domain": uniq(dom), "outboundTag": TagDirect})
	}
	if g.ipv6Block {
		r = append(r, map[string]any{"type": "field", "ip": []string{"::/0"}, "outboundTag": TagBlock})
	}
	if g.blockQUIC {
		r = append(r, map[string]any{"type": "field", "network": "udp", "port": "443", "outboundTag": TagBlock})
	}
	return r
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
