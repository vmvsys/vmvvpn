//go:build !windows

package ui

import "errors"

// TrayOptions — параметры запуска значка.
type TrayOptions struct {
	Version string
	DataDir string
	Show    bool
}

// RunTray доступен только в Windows.
func RunTray(o TrayOptions) error {
	return errors.New("значок в трее доступен только в Windows")
}

// RunWindow доступен только в Windows.
func RunWindow(o WindowOptions) error {
	return errors.New("окно доступно только в Windows")
}

// WindowOptions — параметры окна.
type WindowOptions struct {
	URL        string
	Kind       string
	X, Y, W, H int
	Dark       bool
}

// PopupHostOptions — параметры постоянного окна у трея.
type PopupHostOptions struct {
	URL  string
	W, H int
	Dark bool
}

// RunPopupHost доступен только в Windows.
func RunPopupHost(o PopupHostOptions) error {
	return errors.New("окно доступно только в Windows")
}
