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

// Quit останавливает службы и завершает процесс.
// exit вызывается после stop, даже если stop вернул ошибку.
func Quit(stop func() error, exit func(int)) {
	_ = stop()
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
