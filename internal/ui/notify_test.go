package ui

import (
	"testing"
	"time"

	"vmvvpn/internal/guard"
)

func st(phase, server string) guard.State {
	return guard.State{Enabled: true, Phase: phase, Server: server}
}

func TestNotifierLifecycle(t *testing.T) {
	var n Notifier
	t0 := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	obs := func(s guard.State, sec int) []Toast { return n.Observe(s, true, true, at(sec)) }

	// первое подключение: до 30 секунд тихо
	if got := obs(st("connecting", "A"), 0); len(got) != 0 {
		t.Fatalf("сразу после включения уведомлений быть не должно: %v", got)
	}
	if got := obs(st("on", "A"), 5); len(got) != 0 {
		t.Fatalf("первое успешное подключение — без уведомления: %v", got)
	}
	// короткий сбой (менее 8 секунд): ничего не показываем
	obs(st("connecting", "A"), 10)
	if got := obs(st("on", "A"), 14); len(got) != 0 {
		t.Fatalf("короткий сбой не должен давать уведомлений: %v", got)
	}
	// долгий сбой: одно уведомление о потере и одно о восстановлении
	obs(st("connecting", "A"), 20)
	if got := obs(st("connecting", "A"), 23); len(got) != 0 {
		t.Fatalf("рано: %v", got)
	}
	if got := obs(st("connecting", "A"), 29); len(got) != 1 || got[0].Title != "Соединение с VPN потеряно" {
		t.Fatalf("ожидалось уведомление о потере: %v", got)
	}
	if got := obs(st("connecting", "A"), 40); len(got) != 0 {
		t.Fatalf("о потере сообщаем один раз: %v", got)
	}
	if got := obs(st("on", "B"), 50); len(got) != 1 || got[0].Title != "VPN снова работает" {
		t.Fatalf("ожидалось уведомление о восстановлении: %v", got)
	}
	// смена сервера на ходу
	if got := obs(st("on", "C"), 60); len(got) != 1 || got[0].Title != "VPN переключился на другой сервер" {
		t.Fatalf("ожидалось уведомление о смене сервера: %v", got)
	}
	if got := obs(st("on", "C"), 62); len(got) != 0 {
		t.Fatalf("повторов быть не должно: %v", got)
	}
	// пользователь выключил VPN: всё сбрасывается, ничего не показываем
	off := st("off", "C")
	off.Enabled = false
	if got := obs(off, 70); len(got) != 0 {
		t.Fatalf("выключение пользователем без уведомлений: %v", got)
	}
}

func TestNotifierFirstConnectFails(t *testing.T) {
	var n Notifier
	t0 := time.Now()
	n.Observe(st("connecting", ""), true, true, t0)
	e := st("error", "")
	e.LastError = "нет серверов: проверьте ссылку подписки"
	if got := n.Observe(e, true, true, t0.Add(31*time.Second)); len(got) != 1 || got[0].Text != e.LastError {
		t.Fatalf("первое подключение не удалось: %v", got)
	}
}

func TestNotifierRespectsSetting(t *testing.T) {
	var n Notifier
	t0 := time.Now()
	n.Observe(st("on", "A"), true, false, t0)
	n.Observe(st("connecting", "A"), true, false, t0.Add(time.Second))
	if got := n.Observe(st("connecting", "A"), true, false, t0.Add(20*time.Second)); len(got) != 0 {
		t.Fatalf("при выключенных уведомлениях ничего не показывается: %v", got)
	}
	// включили — следующее событие уже показывается
	if got := n.Observe(st("on", "A"), true, true, t0.Add(30*time.Second)); len(got) != 1 {
		// сообщение о потере уже «отработано» (troubleToast = true), поэтому восстановление показывается
		t.Fatalf("ожидалось уведомление о восстановлении: %v", got)
	}
}
