//go:build (!linux && !darwin && !windows) || ios

package nebula

import (
	"log/slog"
	"net/netip"
	"syscall"

	"github.com/slackhq/nebula/overlay"
)

type noopUnderlayDialer struct{}

func (noopUnderlayDialer) DialControl(_, _ string, _ syscall.RawConn) error { return nil }
func (noopUnderlayDialer) NotifyRebind()                                    {}
func (noopUnderlayDialer) Close() error                                     { return nil }

func newDirectUnderlayDialer(_ *slog.Logger, _ overlay.Device, _ []netip.Prefix, _ directUnderlayConfig) (directUnderlayDialer, error) {
	return noopUnderlayDialer{}, nil
}
