//go:build !windows

package nebula

func defaultVpnPanelStateDir() string {
	return "/var/run/nebula-vpn-panel"
}
