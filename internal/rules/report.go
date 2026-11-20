package rules

import (
	"fmt"
	"sort"
	"strings"
)

// IssueKind — вид замечания.
type IssueKind string

const (
	IssueSkipped IssueKind = "skipped" // строка не применена
	IssueApprox  IssueKind = "approx"  // применена приближённо
	IssueNoop    IssueKind = "noop"    // «не требуется»: настройка относится к Shadowrocket и для Xray смысла не имеет
)

// Issue — замечание к конкретной строке.
type Issue struct {
	Kind   IssueKind `json:"kind"`
	Source string    `json:"source,omitempty"` // пусто — основной конфиг
	Line   int       `json:"line"`
	Text   string    `json:"text"`
	Reason string    `json:"reason"`
}

func (i Issue) String() string {
	where := ""
	if i.Source != "" {
		where = i.Source + ", "
	}
	t := i.Text
	if len(t) > 90 {
		t = t[:90] + "…"
	}
	return fmt.Sprintf("%sстрока %d: %s — %s", where, i.Line, t, i.Reason)
}

// Report — итог применения: сколько строк применено, сколько приближённо, сколько пропущено.
type Report struct {
	Applied int `json:"applied"`
	Approx  int `json:"approx"`
	Skipped int `json:"skipped"`
	// NotNeeded — строки, которые не нужно переносить (параметры iOS и сетевого стека Shadowrocket).
	NotNeeded int     `json:"not_needed,omitempty"`
	Issues    []Issue `json:"issues,omitempty"`
	// Notes — пояснения по [General], [Host] и группам (что именно сделано).
	Notes []string `json:"notes,omitempty"`
	// Sets — сводка по загруженным спискам.
	Sets []SetInfo `json:"sets,omitempty"`
	// Truncated — сколько замечаний не поместилось в Issues.
	Truncated int `json:"truncated,omitempty"`
}

// SetInfo — сведения об одном списке RULE-SET/DOMAIN-SET.
type SetInfo struct {
	URL     string `json:"url"` // маскированная
	Kind    string `json:"kind"`
	Entries int    `json:"entries"`
	Cached  bool   `json:"cached,omitempty"` // взят из кэша
}

const maxIssues = 400

func (r *Report) add(i Issue) {
	switch i.Kind {
	case IssueSkipped:
		r.Skipped++
	case IssueApprox:
		r.Approx++
	case IssueNoop:
		r.NotNeeded++
	}
	if len(r.Issues) < maxIssues {
		r.Issues = append(r.Issues, i)
	} else {
		r.Truncated++
	}
}

func (r *Report) note(format string, a ...any) { r.Notes = append(r.Notes, fmt.Sprintf(format, a...)) }

// Summary — короткая фраза для окна: «применено N, пропущено M».
func (r Report) Summary() string {
	s := fmt.Sprintf("применено %d", r.Applied)
	if r.Approx > 0 {
		s += fmt.Sprintf(", приближённо %d", r.Approx)
	}
	s += fmt.Sprintf(", пропущено %d", r.Skipped)
	if r.NotNeeded > 0 {
		s += fmt.Sprintf(", не требуется %d", r.NotNeeded)
	}
	return s
}

// SkippedByReason группирует пропуски по причине (для краткого вывода).
func (r Report) SkippedByReason() []string {
	cnt := map[string]int{}
	for _, i := range r.Issues {
		if i.Kind == IssueSkipped {
			cnt[i.Reason]++
		}
	}
	type kv struct {
		k string
		n int
	}
	var list []kv
	for k, n := range cnt {
		list = append(list, kv{k, n})
	}
	sort.Slice(list, func(a, b int) bool { return list[a].n > list[b].n || (list[a].n == list[b].n && list[a].k < list[b].k) })
	var out []string
	for _, e := range list {
		out = append(out, fmt.Sprintf("%d × %s", e.n, e.k))
	}
	return out
}

// Text — подробный отчёт для журнала и `rules check`.
func (r Report) Text(all bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Итог: %s\n", r.Summary())
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "  • %s\n", n)
	}
	if len(r.Sets) > 0 {
		b.WriteString("Списки:\n")
		for _, s := range r.Sets {
			c := ""
			if s.Cached {
				c = " (из кэша)"
			}
			fmt.Fprintf(&b, "  %s [%s]: %d записей%s\n", s.URL, s.Kind, s.Entries, c)
		}
	}
	if len(r.Issues) > 0 {
		b.WriteString("Замечания:\n")
		limit := len(r.Issues)
		if !all && limit > 40 {
			limit = 40
		}
		for _, i := range r.Issues[:limit] {
			mark := "пропущено"
			switch i.Kind {
			case IssueApprox:
				mark = "приближённо"
			case IssueNoop:
				mark = "не требуется"
			}
			fmt.Fprintf(&b, "  [%s] %s\n", mark, i)
		}
		if rest := len(r.Issues) - limit + r.Truncated; rest > 0 {
			fmt.Fprintf(&b, "  … и ещё %d (используйте --all)\n", rest)
		}
	}
	return b.String()
}
