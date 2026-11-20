// Package rules разбирает конфиги в синтаксисе Shadowrocket (.conf) и превращает их в маршрутизацию Xray.
//
// Поддерживаемое подмножество и источники описаны в docs/SHADOWROCKET_SYNTAX.md.
// Всё, что нельзя честно отобразить на Xray, не вызывает ошибку: строка пропускается,
// а в отчёте (Report) остаётся номер строки и причина.
package rules

import (
	"fmt"
	"regexp"
	"strings"
)

// Rule — одно правило из раздела [Rule] (или из списка RULE-SET/DOMAIN-SET).
type Rule struct {
	Line      int
	Type      string // DOMAIN, DOMAIN-SUFFIX, ..., AND, OR, NOT, RULE-SET, DOMAIN-SET, FINAL
	Value     string
	Policy    string // как написано в конфиге (PROXY, DIRECT, REJECT или имя группы)
	NoResolve bool
	Sub       []*Rule // для AND/OR/NOT
	Raw       string
	Source    string // "" — основной конфиг; иначе описание списка (маскированная ссылка)
	// Approx — если не пусто, правило применяется приближённо (причина), например блокировка домена вместо адреса.
	Approx string
}

// Group — группа политик из [Proxy Group].
type Group struct {
	Name  string
	Type  string // select, url-test, fallback, load-balance
	Items []string
	Line  int
	// InGeneral — группа найдена в разделе [General] (так делают некоторые готовые конфиги).
	InGeneral bool
}

// HostEntry — строка раздела [Host].
type HostEntry struct {
	Line    int
	Pattern string
	Value   string
}

// KV — значение ключа [General] с номером строки.
type KV struct {
	Value string
	Line  int
}

// Config — разобранный конфиг (до загрузки RULE-SET).
type Config struct {
	General map[string]KV
	Groups  map[string]*Group
	Hosts   []HostEntry
	Rules   []*Rule
	// Issues — проблемы, найденные уже при разборе (неизвестные разделы, битые строки).
	Issues []Issue
	// Sections — сколько строк содержимого было в каждом разделе (для отчёта).
	Sections map[string]int
	// Recognized — найден ли хотя бы один известный заголовок раздела.
	Recognized bool
}

var groupTypes = map[string]bool{"select": true, "url-test": true, "fallback": true, "load-balance": true, "smart": true}

// Parse разбирает текст конфига Shadowrocket. Ошибок не возвращает: проблемные строки уходят в Issues.
func Parse(text string) *Config {
	cfg := &Config{General: map[string]KV{}, Groups: map[string]*Group{}, Sections: map[string]int{}}
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	section, sectionRaw := "", ""
	var rewrites []*Rule // блокировки из [URL Rewrite], превращённые в правила по домену
	for i, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		lineNo := i + 1
		line := strings.TrimSpace(strings.ReplaceAll(raw, "\r", ""))
		if line == "" || isComment(line) {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sectionRaw = strings.TrimSpace(line[1 : len(line)-1])
			section = strings.ToLower(sectionRaw)
			if knownSection(section) {
				cfg.Recognized = true
			}
			continue
		}
		line = stripInlineComment(line)
		if line == "" {
			continue
		}
		cfg.Sections[section]++
		switch section {
		case "general":
			cfg.parseGeneral(lineNo, line)
		case "proxy group":
			cfg.parseGroup(lineNo, line, false)
		case "rule":
			cfg.parseRule(lineNo, line)
		case "host":
			cfg.parseHost(lineNo, line)
		case "url rewrite":
			cfg.parseRewrite(lineNo, line, &rewrites)
		case "proxy":
			cfg.skip(lineNo, line, "узлы берутся из подписки, раздел [Proxy] не используется")
		case "":
			cfg.skip(lineNo, line, "строка вне раздела")
		default:
			cfg.skip(lineNo, line, fmt.Sprintf("раздел [%s] не поддерживается", sectionRaw))
		}
	}
	// Rewrite-блокировки в Shadowrocket действуют раньше раздела [Rule]: ставим их первыми.
	cfg.Rules = append(rewrites, cfg.Rules...)
	return cfg
}

func knownSection(s string) bool {
	switch s {
	case "general", "proxy group", "rule", "host", "proxy", "url rewrite", "header rewrite", "mitm", "script", "map local":
		return true
	}
	return false
}

func isComment(line string) bool {
	return strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";")
}

// stripInlineComment убирает хвостовой комментарий, если перед # или // стоит пробел
// (так «https://» внутри ссылок остаётся нетронутым).
func stripInlineComment(line string) string {
	for i := 1; i < len(line); i++ {
		if (line[i] == '#' || line[i] == ';') && (line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
		if line[i] == '/' && i+1 < len(line) && line[i+1] == '/' && (line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return line
}

func (c *Config) skip(line int, text, reason string) {
	c.Issues = append(c.Issues, Issue{Kind: IssueSkipped, Line: line, Text: text, Reason: reason})
}

func splitKV(line string) (string, string, bool) {
	i := strings.Index(line, "=")
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
}

func (c *Config) parseGeneral(lineNo int, line string) {
	k, v, ok := splitKV(line)
	if !ok {
		c.skip(lineNo, line, "ожидалось «ключ = значение»")
		return
	}
	// некоторые готовые конфиги кладут определения групп прямо в [General]
	first := strings.ToLower(strings.TrimSpace(strings.SplitN(v, ",", 2)[0]))
	if groupTypes[first] {
		c.parseGroup(lineNo, line, true)
		return
	}
	c.General[strings.ToLower(k)] = KV{Value: v, Line: lineNo}
}

func (c *Config) parseGroup(lineNo int, line string, inGeneral bool) {
	name, rest, ok := splitKV(line)
	if !ok {
		c.skip(lineNo, line, "ожидалось «Имя = тип, …»")
		return
	}
	parts := splitTop(rest, ',')
	if len(parts) == 0 {
		c.skip(lineNo, line, "у группы нет типа")
		return
	}
	g := &Group{Name: name, Type: strings.ToLower(strings.TrimSpace(parts[0])), Line: lineNo, InGeneral: inGeneral}
	if !groupTypes[g.Type] {
		c.skip(lineNo, line, fmt.Sprintf("неизвестный тип группы %q", g.Type))
		return
	}
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if p == "" || strings.Contains(p, "=") {
			continue // параметры вида interval=600, url=…, policy-regex-filter=…
		}
		g.Items = append(g.Items, p)
	}
	c.Groups[strings.ToLower(name)] = g
}

func (c *Config) parseHost(lineNo int, line string) {
	k, v, ok := splitKV(line)
	if !ok {
		c.skip(lineNo, line, "ожидалось «домен = значение»")
		return
	}
	c.Hosts = append(c.Hosts, HostEntry{Line: lineNo, Pattern: k, Value: v})
}

func (c *Config) parseRule(lineNo int, line string) {
	r, err := parseRuleLine(line)
	if err != nil {
		c.skip(lineNo, line, err.Error())
		return
	}
	setLine(r, lineNo)
	c.Rules = append(c.Rules, r)
}

func setLine(r *Rule, n int) {
	r.Line = n
	for _, s := range r.Sub {
		setLine(s, n)
	}
}

// parseRuleLine разбирает строку правила целиком: «ТИП,значение,политика[,опции]».
func parseRuleLine(line string) (*Rule, error) {
	idx := strings.Index(line, ",")
	if idx < 0 {
		return nil, fmt.Errorf("в правиле нет запятых")
	}
	typ := strings.ToUpper(strings.TrimSpace(line[:idx]))
	rest := strings.TrimSpace(line[idx+1:])
	r := &Rule{Type: typ, Raw: line}

	switch typ {
	case "AND", "OR", "NOT":
		subs, tail, err := parseLogical(rest)
		if err != nil {
			return nil, err
		}
		r.Sub = subs
		fields := splitTop(strings.TrimPrefix(strings.TrimSpace(tail), ","), ',')
		if len(fields) == 0 || strings.TrimSpace(fields[0]) == "" {
			return nil, fmt.Errorf("после условий не указана политика")
		}
		r.Policy = strings.TrimSpace(fields[0])
		for _, f := range fields[1:] {
			if strings.EqualFold(strings.TrimSpace(f), "no-resolve") {
				r.NoResolve = true
			}
		}
		return r, nil
	case "FINAL":
		fields := splitTop(rest, ',')
		r.Policy = strings.TrimSpace(fields[0])
		if r.Policy == "" {
			return nil, fmt.Errorf("у FINAL не указана политика")
		}
		return r, nil
	}

	fields := splitTop(rest, ',')
	if len(fields) < 2 {
		return nil, fmt.Errorf("ожидалось «%s,значение,политика»", typ)
	}
	r.Value = strings.TrimSpace(fields[0])
	r.Policy = strings.TrimSpace(fields[1])
	if r.Value == "" || r.Policy == "" {
		return nil, fmt.Errorf("пустое значение или политика")
	}
	for _, f := range fields[2:] {
		if strings.EqualFold(strings.TrimSpace(f), "no-resolve") {
			r.NoResolve = true
		}
	}
	return r, nil
}

// parseLogical разбирает «((A,x),(B,y))хвост». Возвращает условия и остаток строки после внешних скобок.
func parseLogical(s string) ([]*Rule, string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "(") {
		return nil, "", fmt.Errorf("условия логического правила должны быть в скобках")
	}
	end := matchParen(s, 0)
	if end < 0 {
		return nil, "", fmt.Errorf("не закрыта скобка")
	}
	inner := s[1:end]
	var subs []*Rule
	for _, part := range splitTop(inner, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.HasPrefix(part, "(") || matchParen(part, 0) != len(part)-1 {
			return nil, "", fmt.Errorf("условие %q должно быть в скобках", part)
		}
		body := strings.TrimSpace(part[1 : len(part)-1])
		sub, err := parseCondition(body)
		if err != nil {
			return nil, "", err
		}
		subs = append(subs, sub)
	}
	if len(subs) == 0 {
		return nil, "", fmt.Errorf("в логическом правиле нет условий")
	}
	return subs, s[end+1:], nil
}

func parseCondition(body string) (*Rule, error) {
	idx := strings.Index(body, ",")
	if idx < 0 {
		return nil, fmt.Errorf("условие %q записано неправильно", body)
	}
	typ := strings.ToUpper(strings.TrimSpace(body[:idx]))
	rest := strings.TrimSpace(body[idx+1:])
	r := &Rule{Type: typ, Raw: body}
	switch typ {
	case "AND", "OR", "NOT":
		subs, tail, err := parseLogical(rest)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(tail) != "" {
			return nil, fmt.Errorf("лишний текст после вложенного условия")
		}
		r.Sub = subs
		return r, nil
	}
	fields := splitTop(rest, ',')
	r.Value = strings.TrimSpace(fields[0])
	for _, f := range fields[1:] {
		if strings.EqualFold(strings.TrimSpace(f), "no-resolve") {
			r.NoResolve = true
		}
	}
	if r.Value == "" {
		return nil, fmt.Errorf("пустое значение в условии %q", body)
	}
	return r, nil
}

// matchParen возвращает индекс скобки, закрывающей скобку в позиции open, или -1.
func matchParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitTop делит строку по разделителю, не заходя внутрь скобок.
func splitTop(s string, sep byte) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

var hostRe = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// wildcardPrefixes — начала регулярных выражений «любой поддомен».
var wildcardPrefixes = []string{`.*\.`, `[\w-]+\.`, `[^/]+\.`, `[^.]+\.`}

// rewriteHost извлекает домен из регулярного выражения адреса вида ^https?://[.*\.]example\.com без пути.
// Если в выражении есть путь или иные условия, адрес без расшифровки HTTPS не различить — вернёт ok=false.
func rewriteHost(re string) (host string, wildcard, ok bool) {
	r := strings.TrimPrefix(re, "^")
	matched := false
	for _, pre := range []string{`https?://`, `https://`, `http://`, `(https?|wss?)://`} {
		if strings.HasPrefix(r, pre) {
			r, matched = r[len(pre):], true
			break
		}
	}
	if !matched {
		return "", false, false
	}
	r = strings.TrimSuffix(r, "$")
	for _, p := range wildcardPrefixes {
		if strings.HasPrefix(r, p) {
			r, wildcard = r[len(p):], true
			break
		}
	}
	h := strings.ToLower(strings.ReplaceAll(r, `\.`, "."))
	if !hostRe.MatchString(h) {
		return "", false, false
	}
	return h, wildcard, true
}

// parseRewrite разбирает строку [URL Rewrite]. Блокировки по домену (без пути) превращаются в правила REJECT,
// остальное пропускается: путь внутри HTTPS виден только при расшифровке (MITM), а сертификаты VMVVPN не ставит.
func (c *Config) parseRewrite(line int, text string, out *[]*Rule) {
	f := strings.Fields(text)
	if len(f) >= 3 && f[1] == "-" && strings.HasPrefix(strings.ToLower(f[2]), "reject") {
		if host, wild, ok := rewriteHost(f[0]); ok {
			typ := "DOMAIN"
			if wild {
				typ = "DOMAIN-SUFFIX"
			}
			*out = append(*out, &Rule{Line: line, Type: typ, Value: host, Policy: "REJECT", Raw: text, Source: "[URL Rewrite]",
				Approx: "блокируется весь домен " + host + ": путь в адресе без расшифровки HTTPS не различить"})
			return
		}
		c.skip(line, text, "блокировка по пути в адресе возможна только с расшифровкой HTTPS (MITM); VMVVPN сертификаты не устанавливает")
		return
	}
	c.skip(line, text, "подмена и перенаправление адресов возможны только с расшифровкой HTTPS (MITM); VMVVPN сертификаты не устанавливает")
}
