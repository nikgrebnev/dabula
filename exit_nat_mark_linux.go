//go:build linux && !android

package nebula

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// exitNatDialControl returns a net.Dialer Control callback that applies Linux
// SO_MARK to outbound exit_nat sockets so policy-based routing can steer exit
// traffic onto a specific WAN uplink without looping back into Nebula.
func exitNatDialControl(_ *slog.Logger, mark int) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("exit_nat setsockopt SO_MARK %#x: %w", mark, sockErr)
		}
		return nil
	}
}

// listenICMPv4Datagram opens a Linux unprivileged datagram ICMPv4 socket and
// applies dialControl when non-nil.
func listenICMPv4Datagram(dialControl func(network, address string, c syscall.RawConn) error) (net.PacketConn, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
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

// listenICMPv4Raw opens a Linux raw ip4:icmp socket with dialControl applied
// via net.ListenConfig.Control when non-nil.
func listenICMPv4Raw(ctx context.Context, dialControl func(network, address string, c syscall.RawConn) error) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: dialControl}
	return lc.ListenPacket(ctx, "ip4:icmp", "0.0.0.0")
}
