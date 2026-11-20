//go:build !windows

package installer

import "errors"

var errOnlyWindows = errors.New("установка доступна только в Windows")

// Setup — запуск установщика (двойной клик по VMVVPN-Setup.exe).
func Setup(version string) error { return errOnlyWindows }

// DoInstall — установка с правами администратора (запускается из Setup через UAC).
func DoInstall(version, resultFile string) error { return errOnlyWindows }

// Uninstall — удаление (запуск пользователем).
func Uninstall(purge, ask bool) error { return errOnlyWindows }

// DoUninstall — удаление с правами администратора.
func DoUninstall(purge bool, resultFile string) error { return errOnlyWindows }

// IsInstalled — установлена ли программа.
func IsInstalled() bool { return false }

// LaunchUI запускает установленное приложение (значок в трее и окно).
func LaunchUI(show bool) error { return errOnlyWindows }

// RegisterAutostart — запуск значка при входе пользователя.
func RegisterAutostart(exe string) error { return errOnlyWindows }

// MessageBox — окно сообщения (в Windows); на других ОС пишет в stderr.
func MessageBox(title, text string, errorIcon bool) {}
