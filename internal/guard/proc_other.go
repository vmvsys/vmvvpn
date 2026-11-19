//go:build !windows

package guard

import "os/exec"

func hideWindow(cmd *exec.Cmd) {}

const isWindows = false
