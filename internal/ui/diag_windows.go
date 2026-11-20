//go:build windows

package ui

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000 /* CREATE_NO_WINDOW */}
}

// platformJobs — сетевые команды Windows для диагностики.
func platformJobs() []struct {
	title string
	name  string
	args  []string
} {
	return []struct {
		title string
		name  string
		args  []string
	}{
		{"ipconfig /all", "ipconfig", []string{"/all"}},
		{"MTU интерфейсов", "netsh", []string{"interface", "ipv4", "show", "subinterfaces"}},
		{"Таблица маршрутов IPv4", "route", []string{"print", "-4"}},
		{"Таблица маршрутов IPv6", "route", []string{"print", "-6"}},
	}
}

func desktopDir() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0); err == nil && p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Desktop")
}

// revealFile открывает Проводник с выделенным файлом.
func revealFile(path string) {
	_ = exec.Command("explorer.exe", "/select,"+path).Start()
}
