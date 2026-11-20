// Package assets — иконки состояний значка в трее (ICO с размерами 16–256), встроенные в exe.
package assets

import "embed"

//go:embed icons/*.ico
var Icons embed.FS

// Icon возвращает ICO для состояния: off, connecting, on, error, app.
func Icon(state string) []byte {
	b, err := Icons.ReadFile("icons/vmvvpn-" + state + ".ico")
	if err != nil {
		b, _ = Icons.ReadFile("icons/vmvvpn-off.ico")
	}
	return b
}
