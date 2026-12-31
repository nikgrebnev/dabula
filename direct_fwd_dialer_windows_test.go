//go:build windows

package nebula

import (
	"encoding/binary"
	"math"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type stubRawConn struct {
	called bool
}

func (s *stubRawConn) Control(func(fd uintptr)) error {
	s.called = true
	return nil
}

func (s *stubRawConn) Read(func(fd uintptr) bool) error {
	return nil
}

func (s *stubRawConn) Write(func(fd uintptr) bool) error {
	return nil
}

var _ syscall.RawConn = (*stubRawConn)(nil)

func TestSelectBestUnderlayIfIndex(t *testing.T) {
	const (
		wintunLUID   winipcfg.LUID = 100
		ethLUID      winipcfg.LUID = 200
		wifiLUID     winipcfg.LUID = 300
		lteLUID      winipcfg.LUID = 400
		fallbackLUID winipcfg.LUID = 500
	)

	t.Run("excludes wintun even with metric zero and skips non-up adapters", func(t *testing.T) {
		ifs := []winipcfg.MibIfRow2{
			{InterfaceLUID: wintunLUID, InterfaceIndex: 12, OperStatus: winipcfg.IfOperStatusUp},
			{InterfaceLUID: wifiLUID, InterfaceIndex: 8, OperStatus: winipcfg.IfOperStatusDown},
			{InterfaceLUID: ethLUID, InterfaceIndex: 5, OperStatus: winipcfg.IfOperStatusUp},
		}
		ipifs := []winipcfg.MibIPInterfaceRow{
			{InterfaceLUID: wintunLUID, InterfaceIndex: 12, Metric: 0},
			{InterfaceLUID: wifiLUID, InterfaceIndex: 8, Metric: 1},
			{InterfaceLUID: ethLUID, InterfaceIndex: 5, Metric: 15},
		}
		routes := []winipcfg.MibIPforwardRow2{
			{
				InterfaceLUID:     wintunLUID,
				InterfaceIndex:    12,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            0,
			},
			{
				InterfaceLUID:     wifiLUID,
				InterfaceIndex:    8,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            0,
			},
			{
				InterfaceLUID:     ethLUID,
				InterfaceIndex:    5,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            25,
			},
		}

		got := selectBestUnderlayIfIndex(routes, ipifs, ifs, wintunLUID)
		assert.Equal(t, uint32(5), got)
	})

	t.Run("combines route metric and interface metric without uint32 overflow", func(t *testing.T) {
		ifs := []winipcfg.MibIfRow2{
			{InterfaceLUID: ethLUID, InterfaceIndex: 5, OperStatus: winipcfg.IfOperStatusUp},
			{InterfaceLUID: wifiLUID, InterfaceIndex: 8, OperStatus: winipcfg.IfOperStatusUp},
			{InterfaceLUID: lteLUID, InterfaceIndex: 9, OperStatus: winipcfg.IfOperStatusUp},
		}
		ipifs := []winipcfg.MibIPInterfaceRow{
			{InterfaceLUID: ethLUID, InterfaceIndex: 5, Metric: 50},
			{InterfaceLUID: wifiLUID, InterfaceIndex: 8, Metric: 10},
			{InterfaceLUID: lteLUID, InterfaceIndex: 9, Metric: 10},
		}
		routes := []winipcfg.MibIPforwardRow2{
			// Combined metric: 10 + 50 = 60
			{
				InterfaceLUID:     ethLUID,
				InterfaceIndex:    5,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            10,
			},
			// Combined metric: 20 + 10 = 30 (wins despite higher route metric)
			{
				InterfaceLUID:     wifiLUID,
				InterfaceIndex:    8,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            20,
			},
			// Combined metric: MaxUint32 + 10 (must not wrap around in uint32)
			{
				InterfaceLUID:     lteLUID,
				InterfaceIndex:    9,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            math.MaxUint32,
			},
		}

		got := selectBestUnderlayIfIndex(routes, ipifs, ifs, wintunLUID)
		assert.Equal(t, uint32(8), got)
	})

	t.Run("skips non-default and loopback routes and falls back to iftable index", func(t *testing.T) {
		ifs := []winipcfg.MibIfRow2{
			{InterfaceLUID: ethLUID, InterfaceIndex: 5, OperStatus: winipcfg.IfOperStatusUp},
			{InterfaceLUID: fallbackLUID, InterfaceIndex: 17, OperStatus: winipcfg.IfOperStatusUp},
		}
		ipifs := []winipcfg.MibIPInterfaceRow{
			{InterfaceLUID: ethLUID, InterfaceIndex: 5, Metric: 1},
			{InterfaceLUID: fallbackLUID, InterfaceIndex: 17, Metric: 20},
		}
		routes := []winipcfg.MibIPforwardRow2{
			{
				InterfaceLUID:     ethLUID,
				InterfaceIndex:    5,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 24},
				Metric:            0,
			},
			{
				InterfaceLUID:     ethLUID,
				InterfaceIndex:    5,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            0,
				Loopback:          true,
			},
			{
				InterfaceLUID:     fallbackLUID,
				InterfaceIndex:    0,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            5,
			},
		}

		got := selectBestUnderlayIfIndex(routes, ipifs, ifs, wintunLUID)
		assert.Equal(t, uint32(17), got)
	})

	t.Run("returns zero when no eligible default route exists", func(t *testing.T) {
		ifs := []winipcfg.MibIfRow2{
			{InterfaceLUID: wintunLUID, InterfaceIndex: 12, OperStatus: winipcfg.IfOperStatusUp},
			{InterfaceLUID: wifiLUID, InterfaceIndex: 8, OperStatus: winipcfg.IfOperStatusDormant},
		}
		routes := []winipcfg.MibIPforwardRow2{
			{
				InterfaceLUID:     wintunLUID,
				InterfaceIndex:    12,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            0,
			},
			{
				InterfaceLUID:     wifiLUID,
				InterfaceIndex:    8,
				DestinationPrefix: winipcfg.IPAddressPrefix{PrefixLength: 0},
				Metric:            1,
			},
		}

		got := selectBestUnderlayIfIndex(routes, nil, ifs, wintunLUID)
		assert.Equal(t, uint32(0), got)
	})
}

func TestEncodeWinIPv4UnicastIf(t *testing.T) {
	cases := []struct {
		name      string
		ifIndex   uint32
		wantBytes [4]byte
	}{
		{name: "index 1", ifIndex: 1, wantBytes: [4]byte{0, 0, 0, 1}},
		{name: "index 12", ifIndex: 12, wantBytes: [4]byte{0, 0, 0, 12}},
		{name: "index 128", ifIndex: 128, wantBytes: [4]byte{0, 0, 0, 128}},
		{name: "multi-byte", ifIndex: 0x01020304, wantBytes: [4]byte{0x01, 0x02, 0x03, 0x04}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := encodeWinIPv4UnicastIf(tc.ifIndex)
			var raw [4]byte
			binary.NativeEndian.PutUint32(raw[:], encoded)
			assert.Equalf(t, tc.wantBytes, raw, "ifIndex=%d", tc.ifIndex)
		})
	}
}

func TestDetectUnderlayFamily(t *testing.T) {
	cases := []struct {
		name    string
		network string
		address string
		want    winipcfg.AddressFamily
	}{
		{name: "ip4 icmp", network: "ip4:icmp", address: "0.0.0.0", want: windows.AF_INET},
		{name: "ip4 icmp empty addr", network: "ip4:icmp", address: "", want: windows.AF_INET},
		{name: "tcp4", network: "tcp4", address: "1.2.3.4:443", want: windows.AF_INET},
		{name: "udp4", network: "udp4", address: "8.8.8.8:53", want: windows.AF_INET},
		{name: "tcp6", network: "tcp6", address: "[2001:db8::1]:443", want: windows.AF_INET6},
		{name: "udp6", network: "udp6", address: "[::1]:53", want: windows.AF_INET6},
		{name: "ip6 icmp", network: "ip6:ipv6-icmp", address: "::", want: windows.AF_INET6},
		{name: "tcp generic v4", network: "tcp", address: "198.51.100.1:443", want: windows.AF_INET},
		{name: "udp generic v6", network: "udp", address: "[2001:db8::2]:53", want: windows.AF_INET6},
		{name: "ip generic v4", network: "ip:icmp", address: "198.51.100.1", want: windows.AF_INET},
		{name: "unix", network: "unix", address: "/tmp/test.sock", want: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := detectUnderlayFamily(tc.network, tc.address)
			assert.Equalf(t, tc.want, got, "network=%q address=%q", tc.network, tc.address)
		})
	}
}

func TestWinUnderlayDialerSafety(t *testing.T) {
	var nilDialer *winUnderlayDialer
	raw := &stubRawConn{}
	require.NoError(t, nilDialer.DialControl("tcp4", "1.2.3.4:443", raw))
	assert.False(t, raw.called)
	nilDialer.NotifyRebind()
	require.NoError(t, nilDialer.Close())

	d := &winUnderlayDialer{}
	require.NoError(t, d.DialControl("tcp4", "1.2.3.4:443", raw))
	assert.False(t, raw.called)

	require.NoError(t, d.Close())
	require.NoError(t, d.Close())
	assert.True(t, d.closed.Load())
	d.NotifyRebind()
}
