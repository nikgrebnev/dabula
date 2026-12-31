//go:build darwin && !ios

package nebula

import (
	"context"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

var exitNatMarkWarnOnce sync.Once

// exitNatDialControl logs a single warning on Darwin where SO_MARK is
// unavailable and leaves outbound exit_nat sockets unmarked.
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

// listenICMPv4Datagram opens a macOS unprivileged datagram ICMPv4 socket with
// IP_STRIPHDR enabled so incoming replies deliver the ICMP payload without the
// outer IPv4 header, and applies dialControl when non-nil.
func listenICMPv4Datagram(dialControl func(network, address string, c syscall.RawConn) error) (net.PacketConn, error) {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_STRIPHDR, 1); err != nil {
		_ = unix.Close(fd)
		return nil, os.NewSyscallError("setsockopt", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{}); err != nil {
		_ = unix.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	f := os.NewFile(uintptr(fd), "datagram-icmp4")
	pc, err := net.FilePacketConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	if dialControl != nil {
		if err := applyPacketConnControl(pc, "udp4", "0.0.0.0", dialControl); err != nil {
			_ = pc.Close()
			return nil, err
		}
	}
	return pc, nil
}

// listenICMPv4Raw opens a macOS raw ip4:icmp socket with dialControl applied
// via net.ListenConfig.Control when non-nil.
func listenICMPv4Raw(ctx context.Context, dialControl func(network, address string, c syscall.RawConn) error) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: dialControl}
	return lc.ListenPacket(ctx, "ip4:icmp", "0.0.0.0")
}
