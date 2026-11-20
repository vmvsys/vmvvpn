// Package installer — установка, обновление и удаление VMVVPN одним файлом.
package installer

import (
	"os"
	"path/filepath"
	"strings"
)

// Имена, под которыми программа живёт в системе.
const (
	AppName      = "VMVVPN"
	ExeName      = "vmvvpn.exe"
	RunValue     = "VMVVPN"
	UninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VMVVPN`
)

// InstallDir — каталог программы: %ProgramFiles%\VMVVPN.
func InstallDir() string {
	if d := os.Getenv("VMVVPN_HOME"); d != "" {
		return d
	}
	pf := os.Getenv("ProgramW6432")
	if pf == "" {
		pf = os.Getenv("ProgramFiles")
	}
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, AppName)
}

// DataDir — каталог данных: %ProgramData%\VMVVPN.
func DataDir() string {
	if d := os.Getenv("VMVVPN_DATA"); d != "" {
		return d
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, AppName)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".vmvvpn"
	}
	return filepath.Join(home, ".vmvvpn")
}

// InstalledExe — путь к установленной программе.
func InstalledExe() string { return filepath.Join(InstallDir(), ExeName) }

// RunningFromInstallDir сообщает, что текущий exe лежит в каталоге установки.
func RunningFromInstallDir() bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	return strings.EqualFold(filepath.Clean(filepath.Dir(self)), filepath.Clean(InstallDir()))
}
