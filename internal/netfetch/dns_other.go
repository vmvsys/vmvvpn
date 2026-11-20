//go:build !windows

package netfetch

// PhysicalDNSServers на не-Windows не определяется: DNS провайдера для прямых доменов не используется.
func PhysicalDNSServers() []string { return nil }
