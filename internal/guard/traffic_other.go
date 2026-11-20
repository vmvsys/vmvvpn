//go:build !windows

package guard

// На не-Windows адаптера туннеля нет.
func platformTunCounters() (rx, tx uint64, ok bool) { return 0, 0, false }
