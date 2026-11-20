//go:build !windows

package guard

import "os/exec"

const isWindows = false

func hideWindow(cmd *exec.Cmd) {}

// attachToJob на не-Windows ничего не делает.
func attachToJob(cmd *exec.Cmd) {}
