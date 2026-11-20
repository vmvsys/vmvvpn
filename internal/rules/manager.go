package rules

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"vmvvpn/internal/netfetch"
	"vmvvpn/internal/settings"
)

// Status — состояние правил для окна и журнала.
type Status struct {
	URLSet    bool      `json:"url_set"`
	Active    bool      `json:"active"`               // правила сейчас применены
	LastTry   time.Time `json:"last_try,omitempty"`   // последняя попытка обновления
	LastOK    time.Time `json:"last_ok,omitempty"`    // последняя удачная загрузка из сети
	LastError string    `json:"last_error,omitempty"` // почему не удалось (по-русски, без секретов)
	FromCache bool      `json:"from_cache,omitempty"` // применена сохранённая копия, сеть недоступна
	Summary   string    `json:"summary,omitempty"`    // «применено N, пропущено M»
	Applied   int       `json:"applied"`
	Approx    int       `json:"approx"`
	Skipped   int       `json:"skipped"`
	Issues    []Issue   `json:"issues,omitempty"`
	Notes     []string  `json:"notes,omitempty"`
	Hash      string    `json:"hash,omitempty"`
}

// Manager загружает, кэширует и применяет правила Shadowrocket.
type Manager struct {
	dir      string
	opts     func() Options
	logf     func(format string, a ...any)
	fetch    func(ctx context.Context, url string, max int64) ([]byte, error)
	validate func(ctx context.Context, c *Compiled) error

	refreshMu sync.Mutex // одно обновление за раз
	mu        sync.RWMutex
	active    *Compiled
	activeURL string
	st        Status
}

// NewManager создаёт менеджер. dir — папка кэша (внутри каталога данных).
func NewManager(dir string, opts func() Options, logf func(string, ...any)) *Manager {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Manager{
		dir: dir, opts: opts, logf: logf,
		fetch: func(ctx context.Context, url string, max int64) ([]byte, error) {
			return netfetch.Get(ctx, url, netfetch.Options{MaxBytes: max, UserAgent: "VMVVPN/1.0"})
		},
	}
}

// SetFetch заменяет способ загрузки (для тестов).
func (m *Manager) SetFetch(f func(ctx context.Context, url string, max int64) ([]byte, error)) {
	m.fetch = f
}

// SetValidator задаёт проверку готовых правил (в службе — запуск `xray run -test`).
func (m *Manager) SetValidator(v func(ctx context.Context, c *Compiled) error) { m.validate = v }

// Active возвращает применённые правила (nil — правила не заданы или не загружены).
func (m *Manager) Active() *Compiled {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.active
}

// Status возвращает копию состояния.
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.st
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

func (m *Manager) mainPath(url string) string {
	return filepath.Join(m.dir, "main-"+shortHash(url)+".conf")
}
func (m *Manager) setPath(url string) string {
	return filepath.Join(m.dir, "set-"+shortHash(url)+".txt")
}
func modTime(p string) time.Time {
	if fi, err := os.Stat(p); err == nil {
		return fi.ModTime()
	}
	return time.Time{}
}

const (
	maxMainBytes = 16 << 20
	maxSetBytes  = 24 << 20
)

// LoadCached при запуске службы поднимает правила из кэша без сети.
func (m *Manager) LoadCached(ctx context.Context, url string) {
	if url == "" {
		m.mu.Lock()
		m.st = Status{}
		m.mu.Unlock()
		return
	}
	text, err := os.ReadFile(m.mainPath(url))
	if err != nil {
		m.mu.Lock()
		m.st.URLSet = true
		m.mu.Unlock()
		return
	}
	c, err := Build(ctx, string(text), m.cacheOnlyFetcher(), m.options())
	if err != nil {
		m.logf("правила: сохранённая копия не применилась: %v", err)
		return
	}
	m.mu.Lock()
	m.active, m.activeURL = c, url
	m.st = m.statusFrom(c, modTime(m.mainPath(url)), time.Time{}, "", true)
	m.mu.Unlock()
	m.logf("правила: загружены из кэша (%s)", c.Report.Summary())
}

func (m *Manager) options() Options {
	if m.opts != nil {
		return m.opts()
	}
	return Options{}
}

func (m *Manager) statusFrom(c *Compiled, lastOK, lastTry time.Time, lastErr string, fromCache bool) Status {
	return Status{
		URLSet: true, Active: true, LastOK: lastOK, LastTry: lastTry, LastError: lastErr, FromCache: fromCache,
		Summary: c.Report.Summary(), Applied: c.Report.Applied, Approx: c.Report.Approx, Skipped: c.Report.Skipped,
		Issues: c.Report.Issues, Notes: c.Report.Notes, Hash: c.Hash,
	}
}

func (m *Manager) cacheOnlyFetcher() Fetcher {
	return FetcherFunc(func(ctx context.Context, url string) ([]byte, bool, error) {
		b, err := os.ReadFile(m.setPath(url))
		if err != nil {
			return nil, true, errors.New("нет сохранённой копии")
		}
		return b, true, nil
	})
}

// netFetcher: сначала сеть (и сохранение в кэш), при неудаче — сохранённая копия.
func (m *Manager) netFetcher() Fetcher {
	return FetcherFunc(func(ctx context.Context, url string) ([]byte, bool, error) {
		b, err := m.fetch(ctx, url, maxSetBytes)
		if err == nil {
			if werr := settings.WriteFileAtomic(m.setPath(url), b, 0o600); werr != nil {
				m.logf("правила: не удалось сохранить список в кэш: %v", werr)
			}
			return b, false, nil
		}
		if cb, cerr := os.ReadFile(m.setPath(url)); cerr == nil {
			m.logf("правила: список %s не скачался (%s) — используется сохранённая копия", netfetch.MaskURL(url), netfetch.MaskText(err.Error(), url))
			return cb, true, nil
		}
		return nil, false, err
	})
}

// Refresh скачивает конфиг и списки, собирает правила и применяет их, если они изменились.
// changed == true означает, что Xray нужно перезапустить. Ошибка не затрагивает уже работающие правила.
func (m *Manager) Refresh(ctx context.Context, url string) (changed bool, err error) {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()
	now := time.Now()

	if url == "" {
		m.mu.Lock()
		changed = m.active != nil
		m.active, m.activeURL = nil, ""
		m.st = Status{}
		m.mu.Unlock()
		if changed {
			m.logf("правила: ссылка очищена, правила отключены")
		}
		return changed, nil
	}
	if verr := netfetch.Validate(url); verr != nil {
		m.setError(now, "ссылка на правила: "+verr.Error())
		return false, fmt.Errorf("ссылка на правила: %w", verr)
	}

	fromCache := false
	lastOK := now
	text, ferr := m.fetch(ctx, url, maxMainBytes)
	if ferr != nil {
		msg := netfetch.MaskText(ferr.Error(), url)
		cached, cerr := os.ReadFile(m.mainPath(url))
		if cerr != nil {
			m.setError(now, "не удалось скачать правила: "+msg)
			return false, fmt.Errorf("не удалось скачать правила: %s", msg)
		}
		m.logf("правила: %s не скачался (%s) — используется сохранённая копия", netfetch.MaskURL(url), msg)
		text, fromCache, lastOK = cached, true, modTime(m.mainPath(url))
	}

	c, berr := Build(ctx, string(text), m.netFetcher(), m.options())
	if berr != nil {
		msg := netfetch.MaskText(berr.Error(), url)
		m.setError(now, "правила не применены: "+msg)
		m.logf("правила: %s", msg)
		return false, fmt.Errorf("правила не применены: %s", msg)
	}

	m.mu.RLock()
	same := m.active != nil && m.activeURL == url && m.active.Hash == c.Hash
	m.mu.RUnlock()
	if !same && m.validate != nil {
		if verr := m.validate(ctx, c); verr != nil {
			msg := fmt.Sprintf("Xray не принял правила: %v", verr)
			m.setError(now, msg)
			m.logf("правила: %s", msg)
			return false, errors.New(msg)
		}
	}

	if !fromCache {
		if werr := settings.WriteFileAtomic(m.mainPath(url), text, 0o600); werr != nil {
			m.logf("правила: не удалось сохранить конфиг в кэш: %v", werr)
		}
	}
	errText := ""
	if fromCache {
		errText = "сайт с правилами недоступен — применена сохранённая копия"
	}
	m.mu.Lock()
	if !same {
		m.active, m.activeURL = c, url
	}
	m.st = m.statusFrom(c, lastOK, now, errText, fromCache)
	m.mu.Unlock()

	if same {
		m.logf("правила: без изменений (%s)", c.Report.Summary())
		return false, nil
	}
	m.logf("правила: применены (%s), правил Xray: %d", c.Report.Summary(), len(c.Rules))
	for _, i := range c.Report.Issues {
		if i.Kind == IssueSkipped {
			m.logf("правила: пропущено — %s", i)
		}
	}
	if c.Report.Truncated > 0 {
		m.logf("правила: … и ещё %d замечаний не показаны", c.Report.Truncated)
	}
	return true, nil
}

func (m *Manager) setError(t time.Time, msg string) {
	m.mu.Lock()
	m.st.URLSet = true
	m.st.LastTry = t
	m.st.LastError = msg
	m.mu.Unlock()
}
