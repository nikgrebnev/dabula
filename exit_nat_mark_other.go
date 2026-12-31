//go:build (!linux && !darwin) || android || ios

package nebula

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"syscall"

	"golang.org/x/net/icmp"
)

var exitNatMarkWarnOnce sync.Once

// exitNatDialControl logs a single warning on platforms without SO_MARK support
// and leaves outbound exit_nat sockets unmarked.
func exitNatDialControl(l *slog.Logger, mark int) func(network, address string, c syscall.RawConn) error {
	if mark != 0 {
		exitNatMarkWarnOnce.Do(func() {
			if l != nil {
				l.Warn("exit_nat.mark is only supported on Linux; ignoring", "mark", mark)
			}
		})
	}
	return nil
}

func listenICMPv4Datagram(dialControl func(network, address string, c syscall.RawConn) error) (net.PacketConn, error) {
	if dialControl != nil {
		return nil, errors.New("exit_nat datagram icmpv4 dialControl is unsupported on this platform")
	}
	return icmp.ListenPacket("udp4", "0.0.0.0")
}

func listenICMPv4Raw(ctx context.Context, dialControl func(network, address string, c syscall.RawConn) error) (net.PacketConn, error) {
	if dialControl != nil {
		lc := net.ListenConfig{Control: dialControl}
		return lc.ListenPacket(ctx, "ip4:icmp", "0.0.0.0")
	}
	return icmp.ListenPacket("ip4:icmp", "0.0.0.0")
}
