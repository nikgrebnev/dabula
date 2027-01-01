//go:build linux && !android

package nebula

import (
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

func TestLinuxVpnOS_SelectPhysicalGateway(t *testing.T) {
	links := map[int]netlink.Link{
		1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback}},
		2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 2, Name: "enp0s3", Flags: net.FlagUp}},
		3: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 3, Name: "wlan0", Flags: net.FlagUp}},
		4: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 4, Name: "nebula0", Flags: net.FlagUp}},
		5: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "eth_down", Flags: 0}},
	}

	routes := []netlink.Route{
		// Down interface route (must be ignored)
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 5, Gw: net.ParseIP("192.0.2.1"), Priority: 10},
		// Loopback route (must be ignored)
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 1, Gw: net.ParseIP("127.0.0.1"), Priority: 10},
		// Excluded TUN device (must be ignored)
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 4, Gw: net.ParseIP("198.51.100.1"), Priority: 50},
		// Our own split-default route 0.0.0.0/1 (non-/0, must be ignored)
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 4, Dst: linuxPrefixToIPNet(linuxSplitDefaultLow), Protocol: netlink.RouteProtocol(linuxVpnPanelRouteProto), Priority: 0},
		// Wi-Fi higher metric
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 3, Gw: net.ParseIP("172.20.10.1"), Priority: 600},
		// Ethernet lower metric (should win)
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2, Gw: net.ParseIP("192.168.0.1"), Priority: 100},
	}

	gw, iface, err := linuxSelectPhysicalGateway(routes, links, "nebula0")
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("192.168.0.1"), gw)
	assert.Equal(t, "enp0s3", iface)

	// No default routes -> errNoPhysicalGateway
	_, _, err = linuxSelectPhysicalGateway(nil, links, "nebula0")
	require.ErrorIs(t, err, errNoPhysicalGateway)
}

func TestLinuxVpnOS_BuildRouteSnapshot(t *testing.T) {
	links := map[int]netlink.Link{
		1: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback}},
		2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 2, Name: "enp0s3", Flags: net.FlagUp}},
		4: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 4, Name: "nebula0", Flags: net.FlagUp}},
	}

	routes := []netlink.Route{
		// Connected LAN subnet on enp0s3 -> DirectLinks
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK, LinkIndex: 2, Dst: linuxPrefixToIPNet(netip.MustParsePrefix("192.168.0.0/24")), Protocol: unix.RTPROT_KERNEL},
		// Our own tunnel split-default route on nebula0 (proto 198) -> NOT in DirectLinks
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK, LinkIndex: 4, Dst: linuxPrefixToIPNet(linuxSplitDefaultLow), Protocol: netlink.RouteProtocol(linuxVpnPanelRouteProto)},
		// Our own underlay host route on enp0s3 (proto 198)
		{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_UNIVERSE, LinkIndex: 2, Dst: linuxPrefixToIPNet(netip.MustParsePrefix("198.51.100.10/32")), Gw: net.ParseIP("192.168.0.1"), Protocol: netlink.RouteProtocol(linuxVpnPanelRouteProto)},
	}

	snap := linuxBuildRouteSnapshot(routes, links, []string{"nebula0"})
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")}, snap.DirectLinks)
	assert.True(t, linuxSnapshotHasExactOwnedUnderlayRoute(snap, netip.MustParsePrefix("198.51.100.10/32"), netip.MustParseAddr("192.168.0.1"), "enp0s3"))
}

func TestLinuxVpnOS_RealBackendResolvConf(t *testing.T) {
	dir := t.TempDir()
	resolvPath := filepath.Join(dir, "resolv.conf")
	targetPath := filepath.Join(dir, "upstream-resolv.conf")
	require.NoError(t, os.WriteFile(targetPath, []byte("nameserver 192.0.2.53\n"), 0o644))
	require.NoError(t, os.Symlink(targetPath, resolvPath))

	b := &realLinuxOSBackend{resolvConfPath: resolvPath}
	raw, linkTarget, err := b.ReadResolvConf()
	require.NoError(t, err)
	assert.Equal(t, targetPath, linkTarget)
	assert.Equal(t, "nameserver 192.0.2.53\n", string(raw))

	// Atomic write replaces symlink with regular 0o644 file without modifying original symlink target.
	require.NoError(t, b.WriteResolvConf([]byte("nameserver 1.1.1.1\n")))
	fi, err := os.Lstat(resolvPath)
	require.NoError(t, err)
	assert.Zero(t, fi.Mode()&os.ModeSymlink)
	assert.Equal(t, os.FileMode(0o644), fi.Mode().Perm())
	targetRaw, err := os.ReadFile(targetPath)
	require.NoError(t, err)
	assert.Equal(t, "nameserver 192.0.2.53\n", string(targetRaw), "must not overwrite original symlink target")

	// Restore symlink atomically.
	require.NoError(t, b.RestoreResolvConfSymlink(targetPath))
	restoredTarget, err := os.Readlink(resolvPath)
	require.NoError(t, err)
	assert.Equal(t, targetPath, restoredTarget)
}
