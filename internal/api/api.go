// Package api — управляющий интерфейс службы: JSON поверх HTTP, который слушает именованный канал
// (в Windows, ACL: только SYSTEM, администраторы и интерактивные пользователи) или unix-сокет (разработка).
// Окно и значок общаются со службой только через него.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vmvvpn/internal/guard"
	"vmvvpn/internal/netfetch"
	"vmvvpn/internal/rules"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
)

// Backend — то, что API требует от надзирателя (в тестах и в режиме макета подставляется заглушка).
type Backend interface {
	Snapshot() guard.State
	Settings() settings.Settings
	SaveSettings(settings.Settings) error
	SetEnabled(on bool) error
	RefreshNow(ctx context.Context) guard.RefreshResult
	LogTail(name string, n int) []string
	ExplainTarget(ctx context.Context, input string) (rules.Explanation, error)
	RouteJournal(limit int) []guard.RouteEntry
	ClearRouteJournal()
	PingServers(ctx context.Context) map[string]int
}

// SettingsView — настройки, которые видит и меняет окно.
type SettingsView struct {
	SubscriptionURL     string `json:"subscription_url"`
	RulesURL            string `json:"rules_url"`
	RefreshMinutes      int    `json:"refresh_minutes"`
	RulesRefreshMinutes int    `json:"rules_refresh_minutes"`
	PreferredServer     string `json:"preferred_server"` // пусто — автоматически
	UDPMode             string `json:"udp_mode"`
	BlockQUIC           bool   `json:"block_quic"`
	IPv6                string `json:"ipv6"`
	Mode                string `json:"mode"`
	KillSwitch          bool   `json:"kill_switch"`
	Notify              bool   `json:"notify"`
	RouteLog            bool   `json:"route_log"`
	Language            string `json:"language"`
}

func viewOf(s settings.Settings) SettingsView {
	return SettingsView{
		SubscriptionURL: s.SubscriptionURL, RulesURL: s.RulesURL,
		RefreshMinutes: s.RefreshMinutes, RulesRefreshMinutes: s.RulesRefreshMinutes,
		PreferredServer: s.PreferredServer, UDPMode: s.UDPMode, BlockQUIC: s.BlockQUIC, IPv6: s.IPv6,
		Mode: s.Mode, KillSwitch: s.KillSwitch, Notify: s.Notify, RouteLog: s.RouteLog,
		Language: s.Language,
	}
}

// settingsPatch — частичное изменение: пустые (nil) поля не трогаются.
type settingsPatch struct {
	SubscriptionURL     *string `json:"subscription_url"`
	RulesURL            *string `json:"rules_url"`
	RefreshMinutes      *int    `json:"refresh_minutes"`
	RulesRefreshMinutes *int    `json:"rules_refresh_minutes"`
	PreferredServer     *string `json:"preferred_server"`
	UDPMode             *string `json:"udp_mode"`
	BlockQUIC           *bool   `json:"block_quic"`
	IPv6                *string `json:"ipv6"`
	Mode                *string `json:"mode"`
	KillSwitch          *bool   `json:"kill_switch"`
	Notify              *bool   `json:"notify"`
	RouteLog            *bool   `json:"route_log"`
	Language            *string `json:"language"`
}

func applySettingsPatch(s settings.Settings, p settingsPatch) settings.Settings {
	if p.SubscriptionURL != nil {
		s.SubscriptionURL = settings.NormalizeURL(*p.SubscriptionURL)
	}
	if p.RulesURL != nil {
		s.RulesURL = settings.NormalizeURL(*p.RulesURL)
	}
	if p.RefreshMinutes != nil {
		s.RefreshMinutes = *p.RefreshMinutes
	}
	if p.RulesRefreshMinutes != nil {
		s.RulesRefreshMinutes = *p.RulesRefreshMinutes
	}
	if p.PreferredServer != nil {
		s.PreferredServer = strings.TrimSpace(*p.PreferredServer)
	}
	if p.UDPMode != nil {
		s.UDPMode = *p.UDPMode
	}
	if p.BlockQUIC != nil {
		s.BlockQUIC = *p.BlockQUIC
	}
	if p.IPv6 != nil {
		s.IPv6 = *p.IPv6
	}
	if p.Mode != nil {
		s.Mode = *p.Mode
	}
	if p.KillSwitch != nil {
		s.KillSwitch = *p.KillSwitch
	}
	if p.Notify != nil {
		s.Notify = *p.Notify
	}
	if p.RouteLog != nil {
		s.RouteLog = *p.RouteLog
	}
	if p.Language != nil {
		s.Language = *p.Language
	}
	return s
}

// CheckResult — результат проверки ссылки «на месте».
type CheckResult struct {
	OK      bool     `json:"ok"`
	Message string   `json:"message"`
	Details []string `json:"details,omitempty"`
}

// Handler возвращает обработчик API.
func Handler(b Backend, version string) http.Handler {
	mux := http.NewServeMux()
	jsonOut := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, code int, msg string) { jsonOut(w, code, map[string]string{"error": msg}) }

	mux.HandleFunc("GET /state", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, b.Snapshot()) })
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, 200, map[string]string{"version": version})
	})
	mux.HandleFunc("GET /settings", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, viewOf(b.Settings())) })
	mux.HandleFunc("PUT /settings", func(w http.ResponseWriter, r *http.Request) {
		var p settingsPatch
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&p); err != nil {
			fail(w, 400, "не удалось разобрать запрос")
			return
		}
		s := applySettingsPatch(b.Settings(), p)
		if err := b.SaveSettings(s); err != nil {
			fail(w, 400, err.Error())
			return
		}
		jsonOut(w, 200, viewOf(b.Settings()))
	})
	mux.HandleFunc("POST /enable", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			On bool `json:"on"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
			fail(w, 400, "не удалось разобрать запрос")
			return
		}
		if err := b.SetEnabled(req.On); err != nil {
			fail(w, 409, err.Error())
			return
		}
		jsonOut(w, 200, b.Snapshot())
	})
	mux.HandleFunc("POST /refresh", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
		defer cancel()
		jsonOut(w, 200, b.RefreshNow(ctx))
	})
	mux.HandleFunc("POST /check", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Kind string `json:"kind"`
			URL  string `json:"url"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
			fail(w, 400, "не удалось разобрать запрос")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		jsonOut(w, 200, CheckURL(ctx, req.Kind, req.URL))
	})
	mux.HandleFunc("POST /explain", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input string `json:"input"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
			fail(w, 400, "не удалось разобрать запрос")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		ex, err := b.ExplainTarget(ctx, req.Input)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
		jsonOut(w, 200, struct {
			rules.Explanation
			Text    string `json:"text"`
			Outcome string `json:"outcome"` // proxy | direct | block
		}{ex, ex.Text(), ex.Results[0].Xray.Outbound})
	})
	mux.HandleFunc("GET /routes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if n <= 0 || n > 1500 {
			n = 300
		}
		jsonOut(w, 200, struct {
			Enabled bool               `json:"enabled"`
			Items   []guard.RouteEntry `json:"items"`
		}{b.Settings().RouteLog, b.RouteJournal(n)})
	})
	mux.HandleFunc("POST /routes/clear", func(w http.ResponseWriter, r *http.Request) {
		b.ClearRouteJournal()
		jsonOut(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /ping", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		jsonOut(w, 200, b.PingServers(ctx))
	})
	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, b.Snapshot().Rules) })
	mux.HandleFunc("GET /log", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		if n <= 0 || n > 2000 {
			n = 300
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		name := "vmvvpn"
		if r.URL.Query().Get("file") == "xray" {
			name = "xray"
		}
		fmt.Fprint(w, strings.Join(b.LogTail(name, n), "\n"))
	})
	return mux
}

// CheckURL проверяет ссылку и объясняет результат по-русски. Секретная часть ссылки в ответ не попадает.
func CheckURL(ctx context.Context, kind, url string) CheckResult {
	url = settings.NormalizeURL(url)
	if url == "" {
		return CheckResult{OK: true, Message: "Ссылка не указана"}
	}
	if err := netfetch.Validate(url); err != nil {
		return CheckResult{Message: capitalize(err.Error())}
	}
	switch kind {
	case "subscription":
		body, err := sub.Fetch(ctx, url)
		if err != nil {
			return CheckResult{Message: friendly(err, url)}
		}
		res, err := sub.Decode(body)
		if err != nil {
			return CheckResult{Message: "Ссылка открылась, но в ней нет серверов VLESS: " + err.Error()}
		}
		details := []string{}
		for _, s := range res.Servers {
			details = append(details, s.String())
		}
		msg := fmt.Sprintf("Готово: найдено серверов — %d", len(res.Servers))
		if len(res.Skipped) > 0 {
			msg += fmt.Sprintf(" (пропущено: %d)", len(res.Skipped))
		}
		return CheckResult{OK: true, Message: msg, Details: details}
	case "rules":
		body, err := netfetch.Get(ctx, url, netfetch.Options{MaxBytes: 16 << 20})
		if err != nil {
			return CheckResult{Message: friendly(err, url)}
		}
		cfg := rules.Parse(string(body))
		if !cfg.Recognized || len(cfg.Rules) == 0 {
			return CheckResult{Message: "Ссылка открылась, но это не конфиг Shadowrocket: не найден раздел [Rule]"}
		}
		sets := len(cfg.SetRefs())
		return CheckResult{OK: true, Message: fmt.Sprintf("Готово: правил в конфиге — %d, внешних списков — %d", len(cfg.Rules), sets)}
	}
	return CheckResult{Message: "Неизвестный вид ссылки"}
}

func friendly(err error, url string) string {
	msg := netfetch.MaskText(err.Error(), url)
	msg = strings.TrimPrefix(msg, "загрузка подписки: ")
	return "Не удалось открыть ссылку: " + msg
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	if r[0] >= 'a' && r[0] <= 'я' {
		r[0] -= 32
	}
	return string(r)
}

// ErrNoService — служба не отвечает.
var ErrNoService = errors.New("служба VMVVPN не отвечает")
