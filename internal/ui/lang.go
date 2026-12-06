package ui

import "strings"

// ResolveLanguage выбирает язык интерфейса.
// choice: "" (как в Windows), "en" или "ru".
// system: язык интерфейса Windows, например "ru" или "ru-RU".
// Русский только если он выбран или если выбор пуст и Windows на русском. Иначе английский.
func ResolveLanguage(choice, system string) string {
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "ru":
		return "ru"
	case "en":
		return "en"
	}
	sys := strings.ToLower(strings.TrimSpace(system))
	if sys == "ru" || strings.HasPrefix(sys, "ru-") {
		return "ru"
	}
	return "en"
}

// EnsureService запускает службу, если она не работает.
// running сообщает текущее состояние. start вызывается только когда служба остановлена.
func EnsureService(running func() bool, start func() error) error {
	if running != nil && running() {
		return nil
	}
	if start == nil {
		return nil
	}
	return start()
}

// Quit закрывает окна, останавливает службу и завершает процесс.
// Окно закрывается до stop: иначе оно остаётся на экране «нет связи со службой».
// exit вызывается после stop, даже если stop вернул ошибку.
func Quit(close func(), stop func() error, exit func(int)) {
	if close != nil {
		close()
	}
	if stop != nil {
		_ = stop()
	}
	exit(0)
}

// ConnectedHelp - дополнительная строка под кнопкой, когда туннель уже включён.
// В режиме правил её нет: там остаётся только текст о ходе подключения.
func ConnectedHelp(mode string) string {
	if mode == "" || mode == "rules" {
		return ""
	}
	return "global"
}
