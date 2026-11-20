package guard

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vmvvpn/internal/settings"
)

// Журнал маршрутов: какие сайты (и по какому правилу-выходу) прошли через туннель.
//
// Данные берутся из строк Xray «app/dispatcher: taking detour [выход] for [tcp:сайт:порт]» (уровень info).
// Журнал не растёт: записи агрегируются по паре «сайт + выход» (счётчик и время последнего обращения),
// хранятся не больше routeLogMax записей и не дольше routeLogTTL; в файл на диск пишется не чаще раза в минуту.

const (
	routeLogMax = 1500
	routeLogTTL = 7 * 24 * time.Hour
)

// RouteEntry — один сайт и то, куда он пошёл.
type RouteEntry struct {
	Host     string    `json:"host"`     // домен или IP
	Outbound string    `json:"outbound"` // proxy | direct | block
	Net      string    `json:"net"`      // tcp | udp
	Port     int       `json:"port"`
	Count    int       `json:"count"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

type routeKey struct{ host, out string }

// RouteJournal — журнал маршрутов в памяти с сохранением на диск.
type RouteJournal struct {
	mu      sync.Mutex
	path    string
	entries map[routeKey]*RouteEntry
	dirty   bool
	saved   time.Time
}

// NewRouteJournal создаёт журнал и загружает сохранённое (если есть).
func NewRouteJournal(path string) *RouteJournal {
	j := &RouteJournal{path: path, entries: map[routeKey]*RouteEntry{}}
	if b, err := os.ReadFile(path); err == nil {
		var list []RouteEntry
		if json.Unmarshal(b, &list) == nil {
			for i := range list {
				e := list[i]
				j.entries[routeKey{e.Host, e.Outbound}] = &e
			}
			j.trimLocked(time.Now())
		}
	}
	return j
}

// Add учитывает одно соединение.
func (j *RouteJournal) Add(host, out, network string, port int, at time.Time) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	k := routeKey{host, out}
	if e := j.entries[k]; e != nil {
		e.Count++
		e.Last, e.Port, e.Net = at, port, network
	} else {
		j.entries[k] = &RouteEntry{Host: host, Outbound: out, Net: network, Port: port, Count: 1, First: at, Last: at}
		if len(j.entries) > routeLogMax+routeLogMax/10 {
			j.trimLocked(at)
		}
	}
	j.dirty = true
}

// trimLocked выбрасывает старое и лишнее.
func (j *RouteJournal) trimLocked(now time.Time) {
	for k, e := range j.entries {
		if now.Sub(e.Last) > routeLogTTL {
			delete(j.entries, k)
		}
	}
	if len(j.entries) <= routeLogMax {
		return
	}
	list := make([]*RouteEntry, 0, len(j.entries))
	for _, e := range j.entries {
		list = append(list, e)
	}
	sort.Slice(list, func(a, b int) bool { return list[a].Last.After(list[b].Last) })
	for _, e := range list[routeLogMax:] {
		delete(j.entries, routeKey{e.Host, e.Outbound})
	}
}

// Snapshot возвращает записи, начиная с самых свежих.
func (j *RouteJournal) Snapshot(limit int) []RouteEntry {
	j.mu.Lock()
	defer j.mu.Unlock()
	list := make([]RouteEntry, 0, len(j.entries))
	for _, e := range j.entries {
		list = append(list, *e)
	}
	sort.Slice(list, func(a, b int) bool { return list[a].Last.After(list[b].Last) })
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list
}

// Clear очищает журнал (и файл).
func (j *RouteJournal) Clear() {
	j.mu.Lock()
	j.entries = map[routeKey]*RouteEntry{}
	j.dirty = false
	j.mu.Unlock()
	_ = os.Remove(j.path)
}

// Flush сохраняет журнал на диск, если он изменился и прошла минута (force — сразу).
func (j *RouteJournal) Flush(force bool) {
	j.mu.Lock()
	if !j.dirty || (!force && time.Since(j.saved) < time.Minute) {
		j.mu.Unlock()
		return
	}
	j.trimLocked(time.Now())
	list := make([]RouteEntry, 0, len(j.entries))
	for _, e := range j.entries {
		list = append(list, *e)
	}
	j.dirty, j.saved = false, time.Now()
	j.mu.Unlock()
	if b, err := json.Marshal(list); err == nil {
		_ = settings.WriteFileAtomic(j.path, b, 0o600)
	}
}

// ---------- разбор журнала Xray ----------

var detourRe = regexp.MustCompile(`app/dispatcher: taking detour \[([A-Za-z0-9_-]+)\] for \[(tcp|udp):(.+):(\d+)\]\s*$`)

// parseDetour выделяет сайт и выход из строки журнала Xray.
func parseDetour(line string) (host, out, network string, port int, ok bool) {
	m := detourRe.FindStringSubmatch(line)
	if m == nil {
		return "", "", "", 0, false
	}
	switch m[1] {
	case "proxy", "direct", "block":
	default:
		return "", "", "", 0, false // dns-out и служебные выходы в журнал не попадают
	}
	p, _ := strconv.Atoi(m[4])
	return strings.Trim(m[3], "[]"), m[1], m[2], p, true
}

var levelRank = map[string]int{"debug": 0, "info": 1, "warning": 2, "error": 3}

// xrayLogFilter принимает вывод Xray построчно: строки о маршрутах уходят в журнал маршрутов,
// в xray.log остаются только строки не ниже выбранного пользователем уровня (по умолчанию warning),
// поэтому режим info у Xray не раздувает файл.
type xrayLogFilter struct {
	out     io.Writer
	level   int
	journal *RouteJournal
	buf     []byte
}

func newXrayLogFilter(out io.Writer, userLevel string, j *RouteJournal) *xrayLogFilter {
	lv, ok := levelRank[strings.ToLower(userLevel)]
	if !ok {
		lv = levelRank["warning"]
	}
	return &xrayLogFilter{out: out, level: lv, journal: j}
}

func (f *xrayLogFilter) Write(p []byte) (int, error) {
	f.buf = append(f.buf, p...)
	for {
		i := bytes.IndexByte(f.buf, '\n')
		if i < 0 {
			if len(f.buf) > 64<<10 { // защита от строки без конца
				f.buf = f.buf[:0]
			}
			break
		}
		line := strings.TrimRight(string(f.buf[:i]), "\r")
		f.buf = f.buf[i+1:]
		f.line(line)
	}
	return len(p), nil
}

func (f *xrayLogFilter) line(line string) {
	if f.journal != nil {
		if host, out, network, port, ok := parseDetour(line); ok {
			f.journal.Add(host, out, network, port, time.Now())
		}
	}
	if f.out == nil || !f.keep(line) {
		return
	}
	_, _ = io.WriteString(f.out, Redact(line)+"\n")
}

// keep решает, нужна ли строка в xray.log. Строки без уровня (запуск, текст ошибок) сохраняются.
func (f *xrayLogFilter) keep(line string) bool {
	for name, rank := range levelRank {
		if strings.Contains(line, "["+strings.ToUpper(name[:1])+name[1:]+"]") {
			return rank >= f.level
		}
	}
	return true
}

// RouteJournalPath — файл журнала маршрутов.
func routeJournalPath(dataDir string) string { return filepath.Join(dataDir, "routes.json") }
