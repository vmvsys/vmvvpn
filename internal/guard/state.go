package guard

import (
	"encoding/json"
	"path/filepath"
	"time"

	"vmvvpn/internal/rules"
	"vmvvpn/internal/settings"
)

// Фазы работы, которые показывает значок и окно.
const (
	PhaseOff        = "off"        // выключено пользователем
	PhaseConnecting = "connecting" // поднимаем туннель или пробуем другой сервер
	PhaseOn         = "on"         // туннель работает
	PhaseError      = "error"      // нужна помощь: нет серверов, нет файлов и т.п.
)

// State — состояние, которое пишется в state.json и отдаётся окну и значку.
type State struct {
	Version  string `json:"version"`
	Enabled  bool   `json:"enabled"`
	Phase    string `json:"phase"`
	Running  bool   `json:"running"`
	Healthy  bool   `json:"healthy"`
	UDP      string `json:"udp"`      // "", "ok", "fail": результат проверки UDP (STUN) через туннель
	Attempts int    `json:"attempts"` // сколько подряд неудачных попыток подключения (0 — всё хорошо)

	Server   string          `json:"server"` // имя текущего сервера
	Address  string          `json:"address"`
	Servers  int             `json:"servers"`
	Names    []string        `json:"server_names,omitempty"` // для выбора сервера в окне
	Profiles []ProfileStatus `json:"profiles,omitempty"`     // каждый загруженный профиль и его отметка
	PID      int             `json:"xray_pid"`

	Since        time.Time    `json:"since"`
	LastRefresh  time.Time    `json:"last_refresh"` // последнее удачное обновление подписки
	SubError     string       `json:"sub_error,omitempty"`
	SubURLSet    bool         `json:"sub_url_set"`
	LastError    string       `json:"last_error"`
	Updated      time.Time    `json:"updated"`
	Rules        rules.Status `json:"rules"`
	PreferredSrv string       `json:"preferred_server"`
	GeoUpdated   time.Time    `json:"geo_updated"` // когда базы geoip/geosite менялись в последний раз
	GeoChecked   time.Time    `json:"geo_checked"`
	GeoError     string       `json:"geo_error,omitempty"`
	Mode         string       `json:"mode"`      // rules | global | direct
	Notify       bool         `json:"notify"`    // показывать уведомления Windows
	StatsOK      bool         `json:"stats_ok"`  // есть счётчики трафика адаптера туннеля
	RxBytes      uint64       `json:"rx_bytes"`  // получено за сеанс, байт
	TxBytes      uint64       `json:"tx_bytes"`  // отправлено за сеанс, байт
	RxSpeed      uint64       `json:"rx_speed"`  // скорость загрузки, байт/с
	TxSpeed      uint64       `json:"tx_speed"`  // скорость отправки, байт/с
	IPv6Mode     string       `json:"ipv6_mode"` // allow | block (выбрано в настройках) | block-auto (нет рабочего IPv6)
	ExitIP       string       `json:"exit_ip"`   // внешний IP-адрес, который видят сайты через туннель
	PingMS       int          `json:"ping_ms"`   // пинг до VPN-сервера, мс (0 — ещё не измерен, -1 — нет ответа)
}

// ProfileStatus - имя профиля из подписки и оценка Classify. Профиль остаётся в списке при любом Level.
type ProfileStatus struct {
	Name  string   `json:"name"`
	Level string   `json:"level,omitempty"`
	Codes []string `json:"codes,omitempty"`
}

func (g *Guard) update(f func(st *State)) {
	g.mu.Lock()
	f(&g.state)
	g.state.Version = g.opt.Version
	g.state.Updated = time.Now()
	snap := g.state
	g.mu.Unlock()
	snap.Rules = g.rules.Status()
	if data, err := json.MarshalIndent(snap, "", "  "); err == nil {
		_ = settings.WriteFileAtomic(filepath.Join(g.opt.DataDir, "state.json"), data, 0o600)
	}
}

// Snapshot возвращает копию текущего состояния.
func (g *Guard) Snapshot() State {
	g.mu.Lock()
	st := g.state
	st.Names = append([]string(nil), g.state.Names...)
	st.Profiles = append([]ProfileStatus(nil), g.state.Profiles...)
	g.mu.Unlock()
	st.Rules = g.rules.Status()
	return st
}
