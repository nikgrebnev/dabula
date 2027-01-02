//go:build darwin && !ios

package nebula

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

type spyRawConn struct {
	fd    uintptr
	calls atomic.Int32
	err   error
}

func (s *spyRawConn) Control(f func(fd uintptr)) error {
	s.calls.Add(1)
	if s.err != nil {
		return s.err
	}
	if f != nil {
		f(s.fd)
	}
	return nil
}

func (s *spyRawConn) Read(func(fd uintptr) bool) error  { return nil }
func (s *spyRawConn) Write(func(fd uintptr) bool) error { return nil }

func TestDarwinUnderlayParseDefaultIface(t *testing.T) {
	tests := []struct {
		name       string
		out        string
		excludeDev string
		want       string
	}{
		{
			name:       "active VPN 0/1 and 128.0/1 selects physical default",
			excludeDev: "utun100",
			out: `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                utun100            UScg              utun100
default            192.168.0.1        UGScg                 en8
127                127.0.0.1          UCS                   lo0
128.0/1            utun100            USc               utun100
`,
			want: "en8",
		},
		{
			name:       "prefers global physical route over secondary IFSCOPE and skips utun and loopback",
			excludeDev: "utun4",
			out: `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                utun4              UScg              utun4
default            127.0.0.1          UGScIg                lo0
default            link#20            UCSIg             utun4
default            10.0.0.1           UGScg                 en8
default            192.168.1.1        UGScIg                en0
128.0/1            utun4              USc               utun4
`,
			want: "en8",
		},
		{
			name:       "falls back to IFSCOPE physical en0 when global default points to utun4",
			excludeDev: "utun100",
			out: `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.8.0.1           UGScg               utun4
default            192.168.1.1        UGScIg                en0
`,
			want: "en0",
		},
		{
			name:       "skips explicit excludeDev even when IFSCOPE",
			excludeDev: "feth0",
			out: `default            10.10.0.1          UGScIg              feth0
default            192.168.1.1        UGScg                 en0
`,
			want: "en0",
		},
		{
			name:       "skips reject and blackhole default routes",
			excludeDev: "utun4",
			out: `default            127.0.0.1          UGScR                 en8
default            127.0.0.1          UGScB                 en9
default            192.168.1.1        UGScg                 en0
`,
			want: "en0",
		},
		{
			name:       "ipv6 prefers IFSCOPE physical en0 and skips system utun interfaces",
			excludeDev: "utun100",
			out: `Routing tables

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::%utun0                            UGcIg               utun0
default                                 fe80::%utun1                            UGcIg               utun1
default                                 fe80::1%en0                             UGcgI                 en0
::1                                     ::1                                     UHL                   lo0
`,
			want: "en0",
		},
		{
			name:       "ipv6 with only utun interfaces returns empty",
			excludeDev: "utun100",
			out: `Routing tables

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::%utun0                            UGcIg               utun0
default                                 fe80::%utun1                            UGcIg               utun1
::1                                     ::1                                     UHL                   lo0
`,
			want: "",
		},
		{
			name:       "empty or header only returns empty",
			excludeDev: "utun4",
			out:        "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n",
			want:       "",
		},
		{
			name:       "parallels bridge IFSCOPE link routes after physical default select en0",
			excludeDev: "utun100",
			out: `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                utun100            UScg              utun100
default            192.168.0.1        UGScg                 en0
default            link#23            UCSIg           bridge100      !
default            link#25            UCSIg           bridge101      !
`,
			want: "en0",
		},
		{
			name:       "parallels bridge IFSCOPE link route before physical default selects en0",
			excludeDev: "utun100",
			out: `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#23            UCSIg           bridge100      !
default            192.168.0.1        UGScg                 en0
`,
			want: "en0",
		},
		{
			name:       "ipv6 link route before physical IFSCOPE default selects en0",
			excludeDev: "utun100",
			out: `Routing tables

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 link#23                                 UCSIg           bridge100
default                                 fe80::1%en0                             UGcgI                 en0
`,
			want: "en0",
		},
		{
			name:       "only link or non-gateway default routes returns empty",
			excludeDev: "utun100",
			out: `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#23            UCSIg           bridge100      !
default            192.168.0.1        USc                   en0
`,
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseDarwinDefaultIface(tc.out, tc.excludeDev)
			assert.Equalf(t, tc.want, got, "parseDarwinDefaultIface(%q)", tc.name)
		})
	}
}

func TestDarwinUnderlayIsIPv4NetworkAddress(t *testing.T) {
	tests := []struct {
		network string
		address string
		want    bool
	}{
		{network: "ip4:icmp", address: "", want: true},
		{network: "ip4:icmp", address: "8.8.8.8", want: true},
		{network: "tcp4", address: "198.51.100.1:443", want: true},
		{network: "udp4", address: "198.51.100.1:53", want: true},
		{network: "tcp6", address: "[2001:db8::1]:443", want: false},
		{network: "udp6", address: "[::1]:53", want: false},
		{network: "ip6:ipv6-icmp", address: "", want: false},
		{network: "tcp", address: "198.51.100.1:443", want: true},
		{network: "udp", address: "8.8.8.8:53", want: true},
		{network: "tcp", address: "198.51.100.1", want: true},
		{network: "tcp", address: "[::ffff:192.0.2.1]:443", want: true},
		{network: "tcp", address: "[2001:4860:4860::8888]:443", want: false},
		{network: "udp", address: "[fe80::1%en0]:53", want: false},
		{network: "udp", address: "2001:4860:4860::8888", want: false},
		{network: "udp", address: "[2001:4860:4860::8888]", want: false},
		{network: "udp", address: "", want: false},
		{network: "tcp", address: "example.com:443", want: false},
	}

	for _, tc := range tests {
		got := isIPv4NetworkAddress(tc.network, tc.address)
		assert.Equalf(t, tc.want, got, "isIPv4NetworkAddress(%q, %q)", tc.network, tc.address)
	}
}

func TestDarwinUnderlayDialControlAndLifecycle(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	t.Run("DialControl skips unbound family and propagates RawConn errors", func(t *testing.T) {
		d := &darwinUnderlayDialer{l: test.NewLogger()}
		spy := &spyRawConn{}

		require.NoError(t, d.DialControl("tcp4", "8.8.8.8:443", spy))
		require.NoError(t, d.DialControl("tcp6", "[2001:4860:4860::8888]:443", spy))
		assert.Equal(t, int32(0), spy.calls.Load())

		d.ifIndex4.Store(12)
		d.ifIndex6.Store(14)

		errBoom := errors.New("raw control failure")
		spyErr := &spyRawConn{err: errBoom}
		err := d.DialControl("ip4:icmp", "", spyErr)
		require.ErrorIs(t, err, errBoom)
		assert.Equal(t, int32(1), spyErr.calls.Load())

		err = d.DialControl("udp", "[2001:4860:4860::8888]:53", spyErr)
		require.ErrorIs(t, err, errBoom)
		assert.Equal(t, int32(2), spyErr.calls.Load())
	})

	t.Run("DialControl binds IP_BOUND_IF and IPV6_BOUND_IF on real sockets", func(t *testing.T) {
		ifaces, err := net.Interfaces()
		require.NoError(t, err)

		var targetIdx int32
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagLoopback != 0 || ifi.Index <= 0 {
				continue
			}
			if ifi.Flags&net.FlagUp != 0 {
				targetIdx = int32(ifi.Index)
				break
			}
			if targetIdx == 0 {
				targetIdx = int32(ifi.Index)
			}
		}
		if targetIdx == 0 {
			t.Skip("no non-loopback network interface available on host")
		}

		d := &darwinUnderlayDialer{l: test.NewLogger()}
		d.ifIndex4.Store(targetIdx)
		d.ifIndex6.Store(targetIdx)

		fd4, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		require.NoError(t, err)
		f4 := os.NewFile(uintptr(fd4), "udp4-bound-if-test")
		pc4, err := net.FilePacketConn(f4)
		_ = f4.Close()
		require.NoError(t, err)
		defer func() { _ = pc4.Close() }()

		sc4, ok := pc4.(syscall.Conn)
		require.True(t, ok)
		rc4, err := sc4.SyscallConn()
		require.NoError(t, err)

		require.NoError(t, d.DialControl("udp", "8.8.8.8:53", rc4))
		var bound4 int
		var getErr4 error
		require.NoError(t, rc4.Control(func(fd uintptr) {
			bound4, getErr4 = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF)
		}))
		require.NoError(t, getErr4)
		assert.Equalf(t, int(targetIdx), bound4, "IP_BOUND_IF mismatch for ifIndex %d", targetIdx)

		fd6, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
		require.NoError(t, err)
		f6 := os.NewFile(uintptr(fd6), "udp6-bound-if-test")
		pc6, err := net.FilePacketConn(f6)
		_ = f6.Close()
		require.NoError(t, err)
		defer func() { _ = pc6.Close() }()

		sc6, ok := pc6.(syscall.Conn)
		require.True(t, ok)
		rc6, err := sc6.SyscallConn()
		require.NoError(t, err)

		require.NoError(t, d.DialControl("udp", "[2001:4860:4860::8888]:53", rc6))
		var bound6 int
		var getErr6 error
		require.NoError(t, rc6.Control(func(fd uintptr) {
			bound6, getErr6 = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF)
		}))
		require.NoError(t, getErr6)
		assert.Equalf(t, int(targetIdx), bound6, "IPV6_BOUND_IF mismatch for ifIndex %d", targetIdx)
	})

	t.Run("NotifyRebind refreshes indices and Close is clean and idempotent", func(t *testing.T) {
		var phase atomic.Int32
		var cmdCalls atomic.Int32

		d := &darwinUnderlayDialer{
			l:          test.NewLogger(),
			excludeDev: "utun100",
			runCmd: func(name string, args ...string) (string, error) {
				cmdCalls.Add(1)
				require.Equal(t, "netstat", name)
				require.Len(t, args, 3)
				switch phase.Load() {
				case 0:
					if args[2] == "inet" {
						return "default 192.168.1.1 UGScIg en0\n", nil
					}
					return "default fe80::1%en0 UGcgI en0\n", nil
				default:
					if args[2] == "inet" {
						return "default 172.20.10.1 UGScg en8\n", nil
					}
					return "default fe80::%utun0 UGcIg utun0\n", nil
				}
			},
			ifaceIndex: func(name string) (int32, error) {
				switch name {
				case "en0":
					return 12, nil
				case "en8":
					return 15, nil
				default:
					return 0, errors.New("unexpected iface")
				}
			},
		}

		d.refresh()
		assert.Equal(t, int32(12), d.ifIndex4.Load())
		assert.Equal(t, int32(12), d.ifIndex6.Load())
		assert.Equal(t, int32(2), cmdCalls.Load())

		phase.Store(1)
		d.NotifyRebind()
		assert.Equal(t, int32(15), d.ifIndex4.Load())
		assert.Equal(t, int32(0), d.ifIndex6.Load())
		assert.Equal(t, int32(4), cmdCalls.Load())

		require.NoError(t, d.Close())
		require.NoError(t, d.Close())
		assert.Equal(t, int32(0), d.ifIndex4.Load())
		assert.Equal(t, int32(0), d.ifIndex6.Load())

		d.NotifyRebind()
		assert.Equal(t, int32(4), cmdCalls.Load())
	})

	t.Run("NewDirectForwarder wires darwinUnderlayDialer when Device is set", func(t *testing.T) {
		dev := newFakeDevice()
		defer func() { _ = dev.Close() }()

		df, err := NewDirectForwarder(DirectForwarderOptions{
			Logger:         test.NewLogger(),
			VPNNetworks:    []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")},
			FallbackMTU:    1380,
			DisableMetrics: true,
			Device:         dev,
			SendReply:      func(netip.Addr, []byte) {},
		})
		require.NoError(t, err)

		_, ok := df.underlayDialer.(*darwinUnderlayDialer)
		assert.True(t, ok)

		df.NotifyRebind()
		require.NoError(t, df.Close())
		require.NoError(t, df.Close())
	})

	t.Run("DialControl lazily refreshes when ifIndex is 0 with 2s throttle", func(t *testing.T) {
		var phase atomic.Int32
		var cmdCalls atomic.Int32
		now := time.Unix(1000, 0)

		d := &darwinUnderlayDialer{
			l:          test.NewLogger(),
			excludeDev: "utun100",
			nowFn:      func() time.Time { return now },
			runCmd: func(name string, args ...string) (string, error) {
				cmdCalls.Add(1)
				if phase.Load() == 0 {
					return "Routing tables\n", nil
				}
				if args[2] == "inet" {
					return "default 192.168.1.1 UGScg en0\n", nil
				}
				return "default fe80::1%en0 UGcgI en0\n", nil
			},
			ifaceIndex: func(name string) (int32, error) {
				if name == "en0" {
					return 12, nil
				}
				return 0, errors.New("unexpected iface")
			},
		}

		// Initial boot refresh finds no default route yet -> indices stay 0.
		d.refresh()
		assert.Equal(t, int32(0), d.ifIndex4.Load())
		assert.Equal(t, int32(2), cmdCalls.Load())

		// Within 2s throttle window, DialControl does not re-run netstat even though en0 appeared.
		phase.Store(1)
		now = now.Add(1 * time.Second)
		errBoundAttempted := errors.New("bound attempted")
		spy := &spyRawConn{err: errBoundAttempted}
		require.NoError(t, d.DialControl("udp", "1.1.1.1:53", spy))
		assert.Equal(t, int32(2), cmdCalls.Load())
		assert.Equal(t, int32(0), d.ifIndex4.Load())
		assert.Equal(t, int32(0), spy.calls.Load())

		// After 2s throttle expires, DialControl lazily refreshes, discovers en0, and binds socket.
		now = now.Add(2 * time.Second)
		err := d.DialControl("udp", "1.1.1.1:53", spy)
		require.ErrorIs(t, err, errBoundAttempted)
		assert.Equal(t, int32(4), cmdCalls.Load())
		assert.Equal(t, int32(12), d.ifIndex4.Load())
		assert.Equal(t, int32(12), d.ifIndex6.Load())
		assert.Equal(t, int32(1), spy.calls.Load())

		// Subsequent DialControl uses cached ifIndex4 without extra netstat calls.
		err = d.DialControl("tcp", "8.8.8.8:443", spy)
		require.ErrorIs(t, err, errBoundAttempted)
		assert.Equal(t, int32(4), cmdCalls.Load())
		assert.Equal(t, int32(2), spy.calls.Load())
	})
}
