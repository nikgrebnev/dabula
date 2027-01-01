//go:build windows

package nebula

import (
	"os"
	"path/filepath"
	"strings"
)

func defaultVpnPanelStateDir() string {
	programData := strings.TrimSpace(os.Getenv("ProgramData"))
	if programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "Dabula", "vpn-panel")
}
