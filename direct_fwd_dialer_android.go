//go:build android

package nebula

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"syscall"

	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/udp"
)

type androidUnderlayDialer struct{}

func newDirectUnderlayDialer(_ *slog.Logger, _ overlay.Device, _ []netip.Prefix, _ directUnderlayConfig) (directUnderlayDialer, error) {
	return androidUnderlayDialer{}, nil
}

func (androidUnderlayDialer) DialControl(network, address string, c syscall.RawConn) error {
	if c == nil {
		return errors.New("android direct_fwd dial control received nil raw conn")
	}
	var protectErr error
	if err := c.Control(func(fd uintptr) {
		if !udp.ProtectSocket(int(fd)) {
			protectErr = fmt.Errorf("android VpnService.protect failed for direct_fwd socket (%s %s, fd=%d)", network, address, int(fd))
		}
	}); err != nil {
		return err
	}
	return protectErr
}

func (androidUnderlayDialer) NotifyRebind() {}

func (androidUnderlayDialer) Close() error { return nil }
