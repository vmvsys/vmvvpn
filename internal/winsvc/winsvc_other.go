//go:build !windows

// Package winsvc: на не-Windows платформах — заглушки, чтобы проект собирался и тестировался на Mac/Linux.
package winsvc

import (
	"context"
	"errors"
)

// ServiceName — имя службы в Windows.
const ServiceName = "VMVVPN"

var errOnlyWindows = errors.New("эта команда доступна только в Windows")

// InstallOptions — параметры установки.
type InstallOptions struct {
	SubURL  string
	DataDir string
	Pause   bool
	Args    []string
}

// UninstallOptions — параметры удаления.
type UninstallOptions struct {
	Purge   bool
	DataDir string
	Pause   bool
	Args    []string
}

func Run(name string, fn func(ctx context.Context) error) error { return errOnlyWindows }
func Install(opt InstallOptions) error                          { return errOnlyWindows }
func Uninstall(opt UninstallOptions) error                      { return errOnlyWindows }
func IsElevated() bool                                          { return false }
func ServiceState() string                                      { return "недоступно (не Windows)" }
