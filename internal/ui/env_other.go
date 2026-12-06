//go:build !windows

package ui

// SystemEnv на не-Windows: акцент Windows 11 по умолчанию (используется в макете).
func SystemEnv() Env {
	env := NewEnv(0x00, 0x67, 0xc0, 1, false)
	env.UILanguage = "en"
	return env
}
