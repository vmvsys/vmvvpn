//go:build !windows

package ui

import (
	"os"
	"os/exec"
	"path/filepath"
)

func hideConsole(cmd *exec.Cmd) {}

func platformJobs() []struct {
	title string
	name  string
	args  []string
} {
	return nil
}

func desktopDir() string {
	if d := os.Getenv("VMVVPN_DESKTOP"); d != "" { // для тестов
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Desktop")
}

func revealFile(path string) {}

func uiLogPath() string { return filepath.Join(os.TempDir(), "vmvvpn-ui.log") }
