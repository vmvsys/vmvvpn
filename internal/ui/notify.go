package ui

import (
	"time"

	"vmvvpn/internal/guard"
)

// Toast — одно уведомление Windows.
type Toast struct{ Title, Text string }

// Notifier решает, когда показывать уведомления: потеря соединения, восстановление, смена сервера.
// Он не обращается к Windows, поэтому проверяется тестами; показывает уведомления значок (toast_windows.go).
type Notifier struct {
	seenOn       bool      // туннель хотя бы раз работал в этом включении
	lastServer   string    // сервер, на котором работал туннель
	trouble      time.Time // с какого момента туннель не работает (нулевое время — работает)
	troubleToast bool      // о проблеме уже сообщили
}

const (
	troubleAfter    = 8 * time.Second  // потеря связи: сообщаем, если не восстановилась за это время
	firstTroubleAft = 30 * time.Second // первое подключение дольше обычного
)

// Observe принимает очередное состояние службы и возвращает уведомления, которые пора показать.
func (n *Notifier) Observe(st guard.State, online bool, enabled bool, now time.Time) []Toast {
	if !online {
		return nil // служба не отвечает: об этом говорит значок
	}
	if !st.Enabled { // пользователь выключил VPN: начинаем заново, ничего не сообщаем
		*n = Notifier{}
		return nil
	}
	var out []Toast
	if st.Phase == guard.PhaseOn {
		switch {
		case n.troubleToast:
			text := "Весь интернет снова идёт через VPN."
			if st.Server != "" {
				text = "Сервер: " + st.Server
			}
			out = append(out, Toast{"VPN снова работает", text})
		case n.seenOn && n.lastServer != "" && st.Server != "" && st.Server != n.lastServer:
			out = append(out, Toast{"VPN переключился на другой сервер", "Новый сервер: " + st.Server})
		}
		n.seenOn, n.lastServer = true, st.Server
		n.trouble, n.troubleToast = time.Time{}, false
	} else {
		if n.trouble.IsZero() {
			n.trouble = now
		}
		wait := firstTroubleAft
		if n.seenOn {
			wait = troubleAfter
		}
		if !n.troubleToast && now.Sub(n.trouble) >= wait {
			title, text := "Соединение с VPN потеряно", "Программа пробует восстановить его."
			if !n.seenOn {
				title, text = "VPN не удаётся подключить", "Программа продолжает пробовать другие серверы."
			}
			if st.Phase == guard.PhaseError && st.LastError != "" {
				text = st.LastError
			}
			out = append(out, Toast{title, text})
			n.troubleToast = true
		}
	}
	if !enabled { // уведомления выключены в настройках: состояние ведём, но ничего не показываем
		return nil
	}
	return out
}
