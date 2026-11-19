//go:build windows

package guard

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// hideWindow запрещает дочернему процессу открывать консольное окно.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

const isWindows = true
