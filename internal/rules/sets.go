package rules

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// MaxSetEntries — предел суммарного числа записей во всех списках.
const MaxSetEntries = 1_500_000

// Set — загруженный список RULE-SET или DOMAIN-SET.
type Set struct {
	Kind   string // RULE-SET | DOMAIN-SET
	Rules  []*Rule
	Issues []Issue
	Cached bool
}

// SetRef — ссылка на список в конфиге.
type SetRef struct {
	URL  string
	Kind string
}

// SetRefs перечисляет все уникальные списки, которые нужно скачать, в порядке появления.
func (c *Config) SetRefs() []SetRef {
	seen := map[string]bool{}
	var out []SetRef
	var walk func(r *Rule)
	walk = func(r *Rule) {
		if r.Type == "RULE-SET" || r.Type == "DOMAIN-SET" {
			key := r.Type + " " + r.Value
			if !seen[key] {
				seen[key] = true
				out = append(out, SetRef{URL: r.Value, Kind: r.Type})
			}
		}
	}
	for _, r := range c.Rules {
		walk(r)
	}
	return out
}

// ParseSet разбирает тело списка. label — маскированная ссылка для отчёта.
func ParseSet(kind, label, text string) *Set {
	s := &Set{Kind: kind}
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	for i, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		lineNo := i + 1
		line := strings.TrimSpace(strings.ReplaceAll(raw, "\r", ""))
		if line == "" || isComment(line) {
			continue
		}
		line = stripInlineComment(line)
		if kind == "DOMAIN-SET" {
			dom := strings.ToLower(line)
			switch {
			case strings.HasPrefix(dom, "+."):
				s.Rules = append(s.Rules, &Rule{Line: lineNo, Type: "DOMAIN-SUFFIX", Value: dom[2:], Source: label})
			case strings.HasPrefix(dom, "."):
				s.Rules = append(s.Rules, &Rule{Line: lineNo, Type: "DOMAIN-SUFFIX", Value: dom[1:], Source: label})
			default:
				s.Rules = append(s.Rules, &Rule{Line: lineNo, Type: "DOMAIN", Value: dom, Source: label})
			}
			continue
		}
		idx := strings.Index(line, ",")
		if idx < 0 {
			s.Issues = append(s.Issues, Issue{Kind: IssueSkipped, Source: label, Line: lineNo, Text: line, Reason: "ожидалось «ТИП,значение»"})
			continue
		}
		typ := strings.ToUpper(strings.TrimSpace(line[:idx]))
		rest := strings.TrimSpace(line[idx+1:])
		r := &Rule{Line: lineNo, Type: typ, Raw: line, Source: label}
		switch typ {
		case "AND", "OR", "NOT":
			subs, _, err := parseLogical(rest)
			if err != nil {
				s.Issues = append(s.Issues, Issue{Kind: IssueSkipped, Source: label, Line: lineNo, Text: line, Reason: err.Error()})
				continue
			}
			r.Sub = subs
		default:
			fields := splitTop(rest, ',')
			r.Value = strings.TrimSpace(fields[0])
			for _, f := range fields[1:] {
				if strings.EqualFold(strings.TrimSpace(f), "no-resolve") {
					r.NoResolve = true
				}
			}
			if r.Value == "" {
				s.Issues = append(s.Issues, Issue{Kind: IssueSkipped, Source: label, Line: lineNo, Text: line, Reason: "пустое значение"})
				continue
			}
		}
		s.Rules = append(s.Rules, r)
	}
	return s
}

// Fetcher отдаёт тело списка по ссылке (из сети или из кэша).
type Fetcher interface {
	Fetch(ctx context.Context, url string) (body []byte, cached bool, err error)
}

// FetcherFunc — функция как Fetcher.
type FetcherFunc func(ctx context.Context, url string) ([]byte, bool, error)

func (f FetcherFunc) Fetch(ctx context.Context, url string) ([]byte, bool, error) { return f(ctx, url) }

// LoadSets скачивает и разбирает все списки конфига (до 4 одновременно).
// Если хотя бы один список получить не удалось, возвращается ошибка: частично применённые правила хуже, чем прежние.
func LoadSets(ctx context.Context, cfg *Config, f Fetcher, mask func(string) string) (map[string]*Set, error) {
	refs := cfg.SetRefs()
	out := make(map[string]*Set, len(refs))
	var mu sync.Mutex
	var errs []string
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, ref := range refs {
		ref := ref
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			body, cached, err := f.Fetch(ctx, ref.URL)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", mask(ref.URL), err))
				return
			}
			set := ParseSet(ref.Kind, mask(ref.URL), string(body))
			set.Cached = cached
			out[ref.Kind+" "+ref.URL] = set
		}()
	}
	wg.Wait()
	total := 0
	for _, set := range out {
		total += len(set.Rules)
	}
	if total > MaxSetEntries {
		errs = append(errs, fmt.Sprintf("в списках слишком много записей (%d, максимум %d)", total, MaxSetEntries))
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return nil, fmt.Errorf("не удалось получить списки правил: %s", strings.Join(errs, "; "))
	}
	return out, nil
}
