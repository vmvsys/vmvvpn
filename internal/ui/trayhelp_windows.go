//go:build windows

package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
)

var uiLogMu sync.Mutex

// uiLogPath — журнал значка (%LOCALAPPDATA%\VMVVPN\ui.log): запуск при входе в Windows, ошибки, закрепление значка.
func uiLogPath() string { return filepath.Join(localAppData(), "ui.log") }

// uiLog дописывает строку в журнал значка; файл не растёт больше ~256 КБ.
func uiLog(format string, a ...any) {
	uiLogMu.Lock()
	defer uiLogMu.Unlock()
	p := uiLogPath()
	if fi, err := os.Stat(p); err == nil && fi.Size() > 256<<10 {
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s  %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
}

// promoteTrayIcon делает значок видимым на панели задач Windows 11: новые значки по умолчанию прячутся
// в скрытую область («^»), и человек думает, что программа не запустилась. Windows хранит настройку
// в HKCU\Control Panel\NotifyIconSettings\<id> (IsPromoted = 1). Это обычная пользовательская настройка,
// её можно изменить и вручную: Параметры → Персонализация → Панель задач → Другие значки в трее.
// Запись появляется только после первого показа значка, поэтому вызывается несколько раз.
func promoteTrayIcon(exe string) (promoted bool) {
	root, err := registry.OpenKey(registry.CURRENT_USER, `Control Panel\NotifyIconSettings`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false // Windows 10 или до 22H2: такой настройки нет
	}
	defer root.Close()
	names, _ := root.ReadSubKeyNames(-1)
	want := strings.ToLower(exe)
	for _, n := range names {
		k, err := registry.OpenKey(registry.CURRENT_USER, `Control Panel\NotifyIconSettings\`+n, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			continue
		}
		path, _, _ := k.GetStringValue("ExecutablePath")
		lp := strings.ToLower(path)
		// путь бывает записан через идентификатор известной папки: {GUID}\VMVVPN\vmvvpn.exe
		if lp == want || strings.HasSuffix(lp, `\vmvvpn\vmvvpn.exe`) {
			if v, _, err := k.GetIntegerValue("IsPromoted"); err != nil || v != 1 {
				if k.SetDWordValue("IsPromoted", 1) == nil {
					promoted = true
				}
			}
		}
		k.Close()
	}
	return promoted
}
