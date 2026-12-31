//go:build linux && !android

package nebula

import (
	"bytes"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestFilterUnderlayRoutes(t *testing.T) {
	links := map[int]netlink.Link{
		1: &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback}},
		2: &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 2, Name: "eth0", Flags: net.FlagUp}},
		3: &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 3, Name: "wlan0", Flags: net.FlagUp}},
		4: &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Index: 4, Name: "nebula1", Flags: net.FlagUp}},
		5: &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "tun9", Flags: net.FlagUp}, LinkType: "tun"},
		6: &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 6, Name: "eth1", Flags: 0}},
	}

	vpnNets := normalizeVPNPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.42.0.0/16"),
		netip.MustParsePrefix("fd42::/48"),
	})

	mustCIDR := func(s string) *net.IPNet {
		t.Helper()
		_, n, err := net.ParseCIDR(s)
		require.NoError(t, err)
		return n
	}

	routes := []netlink.Route{
		// Physical IPv4 default route (Dst nil -> normalized to 0.0.0.0/0).
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_DHCP,
			LinkIndex: 2,
			Gw:        net.ParseIP("192.168.1.1"),
			Priority:  100,
		},
		// Physical IPv6 default route.
		{
			Family:    netlink.FAMILY_V6,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_RA,
			LinkIndex: 2,
			Dst:       mustCIDR("::/0"),
			Gw:        net.ParseIP("fe80::1"),
			Priority:  100,
		},
		// Connected IPv4 LAN route.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_LINK,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_KERNEL,
			LinkIndex: 2,
			Dst:       mustCIDR("192.168.1.0/24"),
			Src:       net.ParseIP("192.168.1.50"),
		},
		// Static IPv4 LAN route on wlan0.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_STATIC,
			LinkIndex: 3,
			Dst:       mustCIDR("172.16.0.0/16"),
			Gw:        net.ParseIP("172.20.0.1"),
			Flags:     unix.RTNH_F_ONLINK,
		},
		// Static IPv6 LAN route on wlan0.
		{
			Family:    netlink.FAMILY_V6,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			Protocol:  unix.RTPROT_STATIC,
			LinkIndex: 3,
			Dst:       mustCIDR("2001:db8:1::/48"),
			Gw:        net.ParseIP("fe80::2"),
		},
		// Broader corporate LAN route (10.0.0.0/8) containing vpnNet 10.42.0.0/16 should remain.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 2,
			Dst:       mustCIDR("10.0.0.0/8"),
			Gw:        net.ParseIP("192.168.1.254"),
		},
		// Excluded: Nebula TUN split default route.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 4,
			Dst:       mustCIDR("0.0.0.0/1"),
		},
		// Excluded: Nebula TUN VPN subnet route.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_LINK,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 4,
			Dst:       mustCIDR("10.42.0.0/16"),
		},
		// Excluded: Nebula TUN IPv6 VPN subnet route.
		{
			Family:    netlink.FAMILY_V6,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_LINK,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 4,
			Dst:       mustCIDR("fd42::/48"),
		},
		// Excluded: generic tun device route.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 5,
			Dst:       mustCIDR("198.51.100.0/24"),
		},
		// Excluded: route inside IPv4 vpnNets even if attached to eth0.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 2,
			Dst:       mustCIDR("10.42.5.0/24"),
			Gw:        net.ParseIP("192.168.1.1"),
		},
		// Excluded: route inside IPv6 vpnNets even if attached to eth0.
		{
			Family:    netlink.FAMILY_V6,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 2,
			Dst:       mustCIDR("fd42:0:0:1::/64"),
			Gw:        net.ParseIP("fe80::1"),
		},
		// Excluded: loopback route.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_LINK,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 1,
			Dst:       mustCIDR("127.0.0.0/8"),
		},
		// Excluded: down interface route.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_LINK,
			Type:      unix.RTN_UNICAST,
			LinkIndex: 6,
			Dst:       mustCIDR("192.0.2.0/24"),
		},
		// Excluded: blackhole route.
		{
			Family:    netlink.FAMILY_V4,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_UNIVERSE,
			Type:      unix.RTN_BLACKHOLE,
			LinkIndex: 2,
			Dst:       mustCIDR("203.0.113.0/24"),
		},
		// Multipath route: keeps eth0 hop, drops nebula1 hop.
		{
			Family:   netlink.FAMILY_V4,
			Table:    unix.RT_TABLE_MAIN,
			Scope:    netlink.SCOPE_UNIVERSE,
			Type:     unix.RTN_UNICAST,
			Dst:      mustCIDR("198.18.0.0/15"),
			Priority: 200,
			MultiPath: []*netlink.NexthopInfo{
				{LinkIndex: 2, Gw: net.ParseIP("192.168.1.1"), Hops: 1},
				{LinkIndex: 4, Gw: net.ParseIP("10.42.0.1"), Hops: 1},
			},
		},
	}

	got, ifaces := filterUnderlayRoutes(routes, links, "nebula1", vpnNets, defaultDirectFwdWANTable)
	assert.Equal(t, []string{"eth0", "wlan0"}, ifaces)
	require.Len(t, got, 7)

	for i, r := range got {
		assert.Equalf(t, defaultDirectFwdWANTable, r.Table, "route %d table", i)
		assert.Equalf(t, directFwdRouteProtocol, r.Protocol, "route %d protocol", i)
		assert.Equalf(t, unix.RTN_UNICAST, r.Type, "route %d type", i)
		assert.NotNilf(t, r.Dst, "route %d dst must be non-nil", i)
	}

	assert.True(t, got[0].Dst.IP.Equal(net.IPv4zero))
	assert.Equal(t, 100, got[0].Priority)
	assert.Equal(t, 2, got[0].LinkIndex)

	assert.True(t, got[1].Dst.IP.Equal(net.IPv6zero))
	assert.Equal(t, netlink.FAMILY_V6, got[1].Family)

	assert.Equal(t, unix.RTNH_F_ONLINK, got[3].Flags)
	assert.Equal(t, 3, got[3].LinkIndex)

	require.Len(t, got[6].MultiPath, 1)
	assert.Equal(t, 2, got[6].MultiPath[0].LinkIndex)
}

func TestBuildDirectFwdRule(t *testing.T) {
	v4 := buildDirectFwdRule(netlink.FAMILY_V4, defaultDirectFwdFwmark, defaultDirectFwdWANTable, directFwdRulePriority)
	assert.Equal(t, unix.AF_INET, v4.Family)
	assert.Equal(t, uint32(0x5182), v4.Mark)
	require.NotNil(t, v4.Mask)
	assert.Equal(t, uint32(0xffffffff), *v4.Mask)
	assert.Equal(t, 5182, v4.Table)
	assert.Equal(t, 5182, v4.Priority)
	assert.Positive(t, v4.Priority)
	assert.Less(t, v4.Priority, 32766)

	v6 := buildDirectFwdRule(netlink.FAMILY_V6, 0x1234, 9001, directFwdRulePriority)
	assert.Equal(t, unix.AF_INET6, v6.Family)
	assert.Equal(t, uint32(0x1234), v6.Mark)
	require.NotNil(t, v6.Mask)
	assert.Equal(t, uint32(0xffffffff), *v6.Mask)
	assert.Equal(t, 9001, v6.Table)
	assert.Equal(t, 5182, v6.Priority)
}

func TestEnsureLooseRPFilter(t *testing.T) {
	setupSysctl := func(t *testing.T, allVal, ifaceVal string) string {
		t.Helper()
		root := t.TempDir()
		allDir := filepath.Join(root, "net", "ipv4", "conf", "all")
		ethDir := filepath.Join(root, "net", "ipv4", "conf", "eth0")
		require.NoError(t, os.MkdirAll(allDir, 0o755))
		require.NoError(t, os.MkdirAll(ethDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(allDir, "rp_filter"), []byte(allVal+"\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(ethDir, "rp_filter"), []byte(ifaceVal+"\n"), 0o644))
		return root
	}

	cases := []struct {
		name        string
		allVal      string
		ifaceVal    string
		wantChanged bool
		wantFinal   string
	}{
		{name: "all 0 iface 0 stays 0", allVal: "0", ifaceVal: "0", wantChanged: false, wantFinal: "0"},
		{name: "all 0 iface 2 stays 2", allVal: "0", ifaceVal: "2", wantChanged: false, wantFinal: "2"},
		{name: "all 0 iface 1 becomes 2", allVal: "0", ifaceVal: "1", wantChanged: true, wantFinal: "2"},
		{name: "all 1 iface 0 becomes 2", allVal: "1", ifaceVal: "0", wantChanged: true, wantFinal: "2"},
		{name: "all 1 iface 1 becomes 2", allVal: "1", ifaceVal: "1", wantChanged: true, wantFinal: "2"},
		{name: "all 1 iface 2 stays 2", allVal: "1", ifaceVal: "2", wantChanged: false, wantFinal: "2"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := setupSysctl(t, tc.allVal, tc.ifaceVal)
			changed, err := ensureLooseRPFilter(root, "eth0")
			require.NoError(t, err)
			assert.Equal(t, tc.wantChanged, changed)

			got, err := readSysctlInt(filepath.Join(root, "net", "ipv4", "conf", "eth0", "rp_filter"))
			require.NoError(t, err)
			want := 0
			switch tc.wantFinal {
			case "2":
				want = 2
			}
			assert.Equal(t, want, got)
		})
	}

	t.Run("invalid interface name rejected", func(t *testing.T) {
		root := t.TempDir()
		_, err := ensureLooseRPFilter(root, "../all")
		require.Error(t, err)
		_, err = ensureLooseRPFilter(root, "")
		require.Error(t, err)
	})

	t.Run("missing or read-only sysctl logs warning and continues", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		d := &linuxUnderlayDialer{
			l:           logger,
			procSysRoot: t.TempDir(),
			warnedRPF:   make(map[string]struct{}),
		}

		d.applyLooseRPFilters([]string{"eth0", "eth0"})
		out := buf.String()
		assert.Contains(t, out, "level=WARN")
		assert.Contains(t, out, "iface=eth0")
	})
}

func TestShouldTriggerResyncHelpers(t *testing.T) {
	assert.False(t, shouldTriggerResyncForRoute(netlink.RouteUpdate{
		Route: netlink.Route{Table: defaultDirectFwdWANTable},
	}, defaultDirectFwdWANTable))
	assert.False(t, shouldTriggerResyncForRoute(netlink.RouteUpdate{
		Route: netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: directFwdRouteProtocol},
	}, defaultDirectFwdWANTable))
	assert.True(t, shouldTriggerResyncForRoute(netlink.RouteUpdate{
		Route: netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_DHCP},
	}, defaultDirectFwdWANTable))

	assert.False(t, shouldTriggerResyncForLink(netlink.LinkUpdate{
		Link: &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "nebula1", Flags: net.FlagUp}},
	}, "nebula1"))
	assert.False(t, shouldTriggerResyncForLink(netlink.LinkUpdate{
		Link: &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}},
	}, "nebula1"))
	assert.True(t, shouldTriggerResyncForLink(netlink.LinkUpdate{
		Link: &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Flags: net.FlagUp}},
	}, "nebula1"))
}

func TestLinuxUnderlayDialerValidationAndNilSafe(t *testing.T) {
	_, err := newDirectUnderlayDialer(nil, nil, nil, directUnderlayConfig{WANTable: unix.RT_TABLE_MAIN})
	require.Error(t, err)
	_, err = newDirectUnderlayDialer(nil, nil, nil, directUnderlayConfig{WANTable: unix.RT_TABLE_LOCAL})
	require.Error(t, err)
	_, err = newDirectUnderlayDialer(nil, nil, nil, directUnderlayConfig{WANTable: -1})
	require.Error(t, err)

	var nilDialer *linuxUnderlayDialer
	require.NoError(t, nilDialer.DialControl("tcp", "1.1.1.1:443", nil))
	nilDialer.NotifyRebind()
	require.NoError(t, nilDialer.Close())
}
