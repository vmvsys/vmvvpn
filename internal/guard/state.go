package guard

import (
	"encoding/json"
	"path/filepath"
	"time"

	"vmvvpn/internal/settings"
)

// State — состояние, которое пишется в state.json (для команды status и будущего значка в трее).
type State struct {
	Version     string    `json:"version"`
	Running     bool      `json:"running"`
	Healthy     bool      `json:"healthy"`
	Server      string    `json:"server"`
	Address     string    `json:"address"`
	Servers     int       `json:"servers"`
	PID         int       `json:"xray_pid"`
	Since       time.Time `json:"since"`
	LastRefresh time.Time `json:"last_refresh"`
	LastError   string    `json:"last_error"`
	Updated     time.Time `json:"updated"`
}

func (g *Guard) update(f func(st *State)) {
	g.mu.Lock()
	f(&g.state)
	g.state.Version = g.opt.Version
	g.state.Updated = time.Now()
	data, err := json.MarshalIndent(g.state, "", "  ")
	g.mu.Unlock()
	if err == nil {
		_ = settings.WriteFileAtomic(filepath.Join(g.opt.DataDir, "state.json"), data, 0o600)
	}
}
