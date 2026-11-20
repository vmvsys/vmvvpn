package guard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vmvvpn/internal/netfetch"
	"vmvvpn/internal/rules"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
)

// Settings возвращает текущие настройки.
func (g *Guard) Settings() settings.Settings { return g.loadSettings() }

// SaveSettings проверяет и сохраняет настройки, затем будит надзирателя.
func (g *Guard) SaveSettings(s settings.Settings) error {
	s.Normalize()
	if s.SubscriptionURL != "" {
		if err := netfetch.Validate(s.SubscriptionURL); err != nil {
			return errors.New("ссылка на подписку: " + err.Error())
		}
	}
	if s.RulesURL != "" {
		if err := netfetch.Validate(s.RulesURL); err != nil {
			return errors.New("ссылка на правила: " + err.Error())
		}
	}
	if err := settings.Save(g.settingsPath(), s); err != nil {
		g.logf("не удалось записать settings.json: %v", err)
		return fmt.Errorf("не удалось записать настройки на диск: %v", err)
	}
	// читаем файл обратно: если запись «молча» не дошла до диска, пользователь узнает об этом сразу
	back, err := settings.Load(g.settingsPath())
	if err != nil || back.SubscriptionURL != s.SubscriptionURL || back.RulesURL != s.RulesURL {
		g.logf("settings.json после записи не совпал с отправленным (ошибка чтения: %v)", err)
		return errors.New("настройки записаны, но не читаются обратно (проверьте права на папку %ProgramData%\\VMVVPN)")
	}
	if !s.RouteLog {
		g.routes.Clear() // журнал выключен — сохранённые сайты не оставляем
	}
	g.logf("настройки сохранены: ссылка на подписку: %s, на правила: %s", yesNo(s.SubscriptionURL != ""), yesNo(s.RulesURL != ""))
	g.cur.Store(s)
	g.update(func(st *State) {
		st.Enabled, st.PreferredSrv = s.Enabled, s.PreferredServer
		st.SubURLSet = s.SubscriptionURL != ""
		st.IPv6Mode = ipv6Mode(s)
		st.Mode, st.Notify = s.Mode, s.Notify
	})
	signal(g.wake)
	signal(g.kick)
	return nil
}

// SetEnabled включает или ставит на паузу туннель. Служба при этом остаётся установленной.
func (g *Guard) SetEnabled(on bool) error {
	s := g.loadSettings()
	if on && s.SubscriptionURL == "" && len(s.Links) == 0 {
		return errors.New("сначала укажите ссылку на подписку в настройках")
	}
	s.Enabled = on
	if on {
		g.probeStreak, g.failStreak = 0, 0
		g.update(func(st *State) { st.Phase, st.Attempts, st.LastError = PhaseConnecting, 0, "" })
	}
	if err := settings.Save(g.settingsPath(), s); err != nil {
		return err
	}
	g.logf("VPN %s пользователем", map[bool]string{true: "включён", false: "выключен"}[on])
	g.update(func(st *State) {
		st.Enabled = on
		if !on {
			st.Phase = PhaseOff
		}
	})
	signal(g.wake)
	return nil
}

// RefreshNow обновляет подписку и правила немедленно (кнопка «Обновить сейчас»).
func (g *Guard) RefreshNow(ctx context.Context) RefreshResult {
	s := g.loadSettings()
	g.logf("обновление по кнопке")
	res := g.refreshAll(ctx, s, true, true, true)
	changed, err := g.updateGeo(ctx, true)
	res.GeoOK, res.GeoChanged = err == nil, changed
	if err != nil {
		res.GeoError = err.Error()
	}
	return res
}

// LogTail возвращает последние n строк журнала: name — "vmvvpn" (служба) или "xray" (ядро).
// Ссылки и адреса почты в тексте маскируются.
func (g *Guard) LogTail(name string, n int) []string {
	file := "vmvvpn.log"
	if name == "xray" {
		file = "xray.log"
	}
	path := filepath.Join(g.opt.DataDir, "logs", file)
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		lines = append(lines, Redact(strings.TrimRight(sc.Text(), "\r")))
		if len(lines) > n*2 {
			lines = lines[len(lines)-n:]
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

func yesNo(b bool) string {
	if b {
		return "да"
	}
	return "нет"
}

// ExplainTarget показывает, как пойдёт трафик к домену или IP по действующим правилам (и по строкам конфига).
func (g *Guard) ExplainTarget(ctx context.Context, input string) (rules.Explanation, error) {
	t, err := rules.ParseTarget(input)
	if err != nil {
		return rules.Explanation{}, err
	}
	c := g.rules.Active()
	if c == nil {
		if g.loadSettings().RulesURL == "" {
			return rules.Explanation{}, errors.New("ссылка на правила не указана: весь трафик идёт через VPN, кроме локальной сети")
		}
		return rules.Explanation{}, errors.New("правила ещё не загружены: нажмите «Обновить сейчас» и повторите")
	}
	resolveErr := t.Resolve(ctx)
	ex := c.Explain(t, rules.LoadGeoIP(filepath.Join(g.assetDir(), "geoip.dat")))
	if resolveErr != nil {
		ex.Notes = append([]string{"DNS не определил адрес: " + resolveErr.Error()}, ex.Notes...)
	}
	return ex, nil
}

// RouteJournal возвращает записи журнала маршрутов (свежие первыми).
func (g *Guard) RouteJournal(limit int) []RouteEntry { return g.routes.Snapshot(limit) }

// ClearRouteJournal очищает журнал маршрутов.
func (g *Guard) ClearRouteJournal() { g.routes.Clear() }

// PingServers измеряет пинг (время TCP-соединения в обход туннеля) до всех серверов подписки: имя → мс, -1 — нет ответа.
func (g *Guard) PingServers(ctx context.Context) map[string]int {
	list, _ := g.srvList.Load().([]sub.Server)
	out := make(map[string]int, len(list))
	if len(list) == 0 {
		return out
	}
	rtt := measure(ctx, list)
	for _, s := range list {
		name := s.Remark
		if name == "" {
			name = s.Address
		}
		d := rtt[s.Key()]
		if d <= 0 {
			out[name] = -1
			continue
		}
		ms := int(d.Milliseconds())
		if ms < 1 {
			ms = 1
		}
		out[name] = ms
	}
	return out
}
