//go:build windows

package ui

import (
	"golang.org/x/sys/windows/registry"
)

func regDword(root registry.Key, path, name string) (uint32, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return uint32(v), err == nil
}

// SystemDark — включена ли тёмная тема приложений (AppsUseLightTheme = 0).
func SystemDark() bool {
	v, ok := regDword(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, "AppsUseLightTheme")
	return ok && v == 0
}

// SystemEnv читает акцентный цвет, масштаб текста и тему из реестра пользователя.
func SystemEnv() Env {
	r, g, b := uint8(0x00), uint8(0x67), uint8(0xc0)
	// DWM\AccentColor — DWORD в формате 0xAABBGGRR
	if v, ok := regDword(registry.CURRENT_USER, `Software\Microsoft\Windows\DWM`, "AccentColor"); ok && v != 0 {
		r, g, b = uint8(v), uint8(v>>8), uint8(v>>16)
	}
	scale := 1.0
	if v, ok := regDword(registry.CURRENT_USER, `Software\Microsoft\Accessibility`, "TextScaleFactor"); ok && v >= 100 && v <= 225 {
		scale = float64(v) / 100
	}
	return NewEnv(r, g, b, scale, SystemDark())
}
