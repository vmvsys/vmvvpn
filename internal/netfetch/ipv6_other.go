//go:build !windows

package netfetch

// HasGlobalIPv6 на не-Windows не определяется (туннель здесь не используется): считаем, что IPv6 есть.
func HasGlobalIPv6() bool { return true }
