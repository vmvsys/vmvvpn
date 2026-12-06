//go:build !windows

// Package winsvc на не-Windows платформах — заглушки: проект собирается и тестируется на Mac/Linux.
package winsvc

import (
	"context"
	"errors"
)

const ServiceName = "VMVVPN"
const DisplayName = "VMVVPN (VPN-служба)"

var errOnlyWindows = errors.New("эта команда доступна только в Windows")

type Events struct{ Resume <-chan struct{} }

func Run(fn func(ctx context.Context, ev Events) error) error   { return errOnlyWindows }
func IsService() bool                                           { return false }
func IsElevated() bool                                          { return false }
func RunElevatedWait(exe string, args []string) (uint32, error) { return 0, errOnlyWindows }
func Exists() bool                                              { return false }
func StateText() string                                         { return "недоступно (не Windows)" }
func Install(exePath string) error                              { return errOnlyWindows }
func Running() bool                                             { return false }
func Start() error                                              { return errOnlyWindows }
func Stop() error                                               { return errOnlyWindows }
func Delete() error                                             { return errOnlyWindows }
