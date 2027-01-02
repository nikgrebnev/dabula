package nebula

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockLinuxOSBackend struct {
	root        bool
	hasNFT      bool
	hasResolved bool

	gw        netip.Addr
	gwIface   string
	gwErr     error
	linksUp   map[string]bool
	directLnk []netip.Prefix
	routes    []linuxRouteInfo

	resolvRaw     []byte
	resolvSymlink string

	// Recorded operations & state
	ops               []string
	lastNFTScript     string
	nftScripts        []string
	nftDeletedTables  []string
	conntrackFlushes  int
	conntrackDeleted  []netip.Prefix
	resolvedSetCalls  []mockResolvedSetCall
	resolvedReverted  []string
	resolvWritten     [][]byte
	resolvSymlinkRest []string

	// Failure hooks
	applyNFTErr        error
	deleteNFTErr       error
	flushConntrackErr  error
	replaceUnderlayErr func(dst netip.Prefix, gw netip.Addr, iface string) error
	replaceTunnelErr   func(dst netip.Prefix, tunDev string) error
	resolvedSetErr     func(iface string, servers []netip.Addr, defaultRoute bool) error
	readResolvErr      error
	writeResolvErr     error
}

type mockResolvedSetCall struct {
	iface        string
	servers      []string
	defaultRoute bool
}

func newMockLinuxOSBackend() *mockLinuxOSBackend {
	return &mockLinuxOSBackend{
		root:        true,
		hasNFT:      true,
		hasResolved: true,
		gw:          netip.MustParseAddr("192.168.0.1"),
		gwIface:     "enp0s3",
		linksUp: map[string]bool{
			"nebula0": true,
			"enp0s3":  true,
			"wlan0":   true,
		},
		directLnk: []netip.Prefix{
			netip.MustParsePrefix("192.168.0.0/24"),
		},
		resolvRaw: []byte("nameserver 192.168.0.1\n"),
	}
}

func (m *mockLinuxOSBackend) IsRoot() bool { return m.root }
func (m *mockLinuxOSBackend) HasNFT() bool { return m.hasNFT }

func (m *mockLinuxOSBackend) ApplyNFT(script string) error {
	m.ops = append(m.ops, "ApplyNFT")
	if m.applyNFTErr != nil {
		return m.applyNFTErr
	}
	m.lastNFTScript = script
	m.nftScripts = append(m.nftScripts, script)
	return nil
}

func (m *mockLinuxOSBackend) DeleteNFTTable(table string) error {
	m.ops = append(m.ops, "DeleteNFTTable:"+table)
	m.nftDeletedTables = append(m.nftDeletedTables, table)
	return m.deleteNFTErr
}

func (m *mockLinuxOSBackend) FlushConntrack() error {
	m.ops = append(m.ops, "FlushConntrack")
	m.conntrackFlushes++
	return m.flushConntrackErr
}

func (m *mockLinuxOSBackend) DeleteConntrackPrefix(p netip.Prefix) error {
	m.ops = append(m.ops, "DeleteConntrack:"+p.String())
	m.conntrackDeleted = append(m.conntrackDeleted, p)
	return nil
}

func (m *mockLinuxOSBackend) ProbePhysicalGateway(excludeTun string) (netip.Addr, string, error) {
	if m.gwErr != nil {
		return netip.Addr{}, "", m.gwErr
	}
	if !m.gw.IsValid() || m.gwIface == "" || (excludeTun != "" && m.gwIface == excludeTun) {
		return netip.Addr{}, "", errNoPhysicalGateway
	}
	return m.gw, m.gwIface, nil
}

func (m *mockLinuxOSBackend) QueryRoutes(_ ...string) (linuxRouteSnapshot, error) {
	snap := linuxRouteSnapshot{
		DirectLinks: slices.Clone(m.directLnk),
		Routes:      slices.Clone(m.routes),
	}
	for _, dl := range m.directLnk {
		snap.Routes = append(snap.Routes, linuxRouteInfo{
			Dst:      dl,
			Iface:    m.gwIface,
			IsDirect: true,
			Protocol: 2, // RTPROT_KERNEL
		})
	}
	return snap, nil
}

func (m *mockLinuxOSBackend) CheckLinkUp(iface string) error {
	if !m.linksUp[iface] {
		return fmt.Errorf("link %s not up", iface)
	}
	return nil
}

func (m *mockLinuxOSBackend) ReplaceUnderlayRoute(dst netip.Prefix, gw netip.Addr, iface string) error {
	m.ops = append(m.ops, fmt.Sprintf("ReplaceUnderlayRoute:%s->%s@%s", dst, gw, iface))
	if m.replaceUnderlayErr != nil {
		if err := m.replaceUnderlayErr(dst, gw, iface); err != nil {
			return err
		}
	}
	norm := dst.Masked()
	m.routes = slices.DeleteFunc(m.routes, func(r linuxRouteInfo) bool {
		return r.Protocol == linuxVpnPanelRouteProto && r.Dst == norm && r.GW.IsValid()
	})
	m.routes = append(m.routes, linuxRouteInfo{
		Dst:      norm,
		GW:       gw,
		Iface:    iface,
		Protocol: linuxVpnPanelRouteProto,
	})
	return nil
}

func (m *mockLinuxOSBackend) DeleteUnderlayRoute(dst netip.Prefix, gw netip.Addr) error {
	m.ops = append(m.ops, fmt.Sprintf("DeleteUnderlayRoute:%s@%s", dst, gw))
	norm := dst.Masked()
	m.routes = slices.DeleteFunc(m.routes, func(r linuxRouteInfo) bool {
		return r.Protocol == linuxVpnPanelRouteProto && r.Dst == norm && r.GW.IsValid()
	})
	return nil
}

func (m *mockLinuxOSBackend) ReplaceTunnelRoute(dst netip.Prefix, tunDev string) error {
	m.ops = append(m.ops, fmt.Sprintf("ReplaceTunnelRoute:%s@%s", dst, tunDev))
	if m.replaceTunnelErr != nil {
		if err := m.replaceTunnelErr(dst, tunDev); err != nil {
			return err
		}
	}
	norm := dst.Masked()
	m.routes = slices.DeleteFunc(m.routes, func(r linuxRouteInfo) bool {
		return r.Protocol == linuxVpnPanelRouteProto && r.Dst == norm && !r.GW.IsValid()
	})
	m.routes = append(m.routes, linuxRouteInfo{
		Dst:      norm,
		Iface:    tunDev,
		Protocol: linuxVpnPanelRouteProto,
	})
	return nil
}

func (m *mockLinuxOSBackend) DeleteTunnelRoute(dst netip.Prefix) error {
	m.ops = append(m.ops, fmt.Sprintf("DeleteTunnelRoute:%s", dst))
	norm := dst.Masked()
	m.routes = slices.DeleteFunc(m.routes, func(r linuxRouteInfo) bool {
		return r.Protocol == linuxVpnPanelRouteProto && r.Dst == norm && !r.GW.IsValid()
	})
	return nil
}

func (m *mockLinuxOSBackend) HasSystemdResolved() bool { return m.hasResolved }

func (m *mockLinuxOSBackend) ResolvedSetDNS(iface string, servers []netip.Addr, defaultRoute bool) error {
	var strs []string
	for _, s := range servers {
		strs = append(strs, s.String())
	}
	m.ops = append(m.ops, fmt.Sprintf("ResolvedSetDNS:%s:%s:default=%v", iface, strings.Join(strs, ","), defaultRoute))
	if m.resolvedSetErr != nil {
		if err := m.resolvedSetErr(iface, servers, defaultRoute); err != nil {
			return err
		}
	}
	m.resolvedSetCalls = append(m.resolvedSetCalls, mockResolvedSetCall{
		iface:        iface,
		servers:      strs,
		defaultRoute: defaultRoute,
	})
	return nil
}

func (m *mockLinuxOSBackend) ResolvedRevert(iface string) error {
	m.ops = append(m.ops, "ResolvedRevert:"+iface)
	m.resolvedReverted = append(m.resolvedReverted, iface)
	return nil
}

func (m *mockLinuxOSBackend) ReadResolvConf() ([]byte, string, error) {
	m.ops = append(m.ops, "ReadResolvConf")
	if m.readResolvErr != nil {
		return nil, "", m.readResolvErr
	}
	return slices.Clone(m.resolvRaw), m.resolvSymlink, nil
}

func (m *mockLinuxOSBackend) WriteResolvConf(content []byte) error {
	m.ops = append(m.ops, "WriteResolvConf")
	if m.writeResolvErr != nil {
		return m.writeResolvErr
	}
	m.resolvRaw = slices.Clone(content)
	m.resolvSymlink = ""
	m.resolvWritten = append(m.resolvWritten, slices.Clone(content))
	return nil
}

func (m *mockLinuxOSBackend) RestoreResolvConfSymlink(target string) error {
	m.ops = append(m.ops, "RestoreResolvConfSymlink:"+target)
	m.resolvSymlink = target
	m.resolvSymlinkRest = append(m.resolvSymlinkRest, target)
	return nil
}

func newTestLinuxDriver(t *testing.T, b *mockLinuxOSBackend) *linuxVpnOSDriver {
	t.Helper()
	return newLinuxVpnOSDriverWithBackend(test.NewLogger(), t.TempDir(), b)
}

func TestLinuxVpnOS_GenerateNFTRuleset(t *testing.T) {
	t.Run("full killswitch ruleset preserves exact stateless rule ordering and atomic table replace", func(t *testing.T) {
		script, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:            "nebula0",
			Killswitch:        true,
			BlockIPv6:         true,
			DefaultAction:     "exit",
			UnderlayGW:        netip.MustParseAddr("192.168.0.1"),
			BypassCIDRs:       []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")},
			PeerCIDRs:         []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
			ViaStaticNets:     []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")},
			DirectDynamicNets: []netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")},
			DirectNets:        []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			ViaNets:           []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		})
		require.NoError(t, err)

		// Atomic idempotent table replace header.
		assert.Contains(t, script, "table inet nebula_vpn_panel\ndelete table inet nebula_vpn_panel\ntable inet nebula_vpn_panel {\n")
		// Stateless output chain: MUST NOT contain conntrack established/related accept.
		assert.Contains(t, script, "type filter hook output priority -10; policy accept;")
		assert.NotContains(t, script, "ct state")
		assert.NotContains(t, script, "established")
		// No empty sets.
		assert.NotContains(t, script, "elements = { }")
		assert.NotContains(t, script, "elements = {}")
		// IPv6 sets omitted when BlockIPv6=true.
		assert.NotContains(t, script, "bypass_v6")
		assert.NotContains(t, script, "peers_v6")
		assert.NotContains(t, script, "oifname \"nebula0\" meta nfproto ipv6 accept")

		// Verify exact rule ordering inside chain output.
		expectedOrder := []string{
			`oifname "lo" accept`,
			`oifname "nebula0" meta nfproto ipv6 drop`,
			`meta nfproto ipv6 drop`,
			`oifname "nebula0" meta nfproto ipv4 accept`,
			`meta nfproto ipv4 udp sport 68 udp dport 67 accept`,
			`ip daddr @bypass_v4 accept`,
			`ip daddr @peers_v4 accept`,
			`ip daddr @via_static_v4 drop`,
			`ip daddr @direct_dyn_v4 accept`,
			`ip daddr @direct_v4 accept`,
			`ip daddr @via_v4 drop`,
			"\t\tdrop\n",
		}
		prevIdx := -1
		for _, rule := range expectedOrder {
			idx := strings.Index(script, rule)
			require.Greater(t, idx, prevIdx, "rule %q missing or out of order in:\n%s", rule, script)
			prevIdx = idx
		}

		// Verify set interval definitions and elements.
		assert.Contains(t, script, "set bypass_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { 192.168.0.0/24, 192.168.0.1 }")
		assert.Contains(t, script, "set peers_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { 198.51.100.10 }")
	})

	t.Run("empty sets and their rules are cleanly omitted", func(t *testing.T) {
		script, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:        "nebula0",
			Killswitch:    true,
			BlockIPv6:     true,
			DefaultAction: "exit",
		})
		require.NoError(t, err)
		assert.NotContains(t, script, "set ")
		assert.NotContains(t, script, "@bypass_v4")
		assert.NotContains(t, script, "@peers_v4")
		assert.NotContains(t, script, "@via_static_v4")
		assert.NotContains(t, script, "@direct_dyn_v4")
		assert.NotContains(t, script, "@direct_v4")
		assert.NotContains(t, script, "@via_v4")
		assert.Contains(t, script, "\t\tdrop\n")
	})

	t.Run("IPv6-only blocking mode without killswitch", func(t *testing.T) {
		script, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:     "nebula0",
			Killswitch: false,
			BlockIPv6:  true,
		})
		require.NoError(t, err)
		assert.Contains(t, script, `oifname "lo" accept`)
		assert.Contains(t, script, `oifname "nebula0" meta nfproto ipv6 drop`)
		assert.Contains(t, script, `meta nfproto ipv6 drop`)
		assert.NotContains(t, script, `udp sport 68`)
		assert.NotContains(t, script, "\t\tdrop\n")
	})

	t.Run("dual-stack killswitch emits IPv6 sets and tunnel IPv6 accept when BlockIPv6 is false", func(t *testing.T) {
		script, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:        "nebula0",
			Killswitch:    true,
			BlockIPv6:     false,
			DefaultAction: "exit",
			UnderlayGW:    netip.MustParseAddr("192.168.0.1"),
			BypassCIDRs:   []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
			PeerCIDRs:     []netip.Prefix{netip.MustParsePrefix("2001:db8:2::10/128")},
			ViaNets:       []netip.Prefix{netip.MustParsePrefix("2001:db8:3::/48")},
		})
		require.NoError(t, err)
		assert.NotContains(t, script, "meta nfproto ipv6 drop")
		assert.Contains(t, script, `oifname "nebula0" meta nfproto ipv6 accept`)
		assert.Contains(t, script, `set bypass_v6 {`)
		assert.Contains(t, script, `ip6 daddr @bypass_v6 accept`)
		assert.Contains(t, script, `set peers_v6 {`)
		assert.Contains(t, script, `ip6 daddr @peers_v6 accept`)
		assert.Contains(t, script, `set via_v6 {`)
		assert.Contains(t, script, `ip6 daddr @via_v6 drop`)
	})

	t.Run("default_action direct omits catch-all drop unless pendingSync is active", func(t *testing.T) {
		_, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:        "nebula0",
			Killswitch:    true,
			BlockIPv6:     false,
			DefaultAction: "direct",
		})
		require.Error(t, err)

		directOpen, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:        "nebula0",
			Killswitch:    true,
			BlockIPv6:     true,
			DefaultAction: "direct",
			PendingSync:   false,
		})
		require.NoError(t, err)
		assert.NotContains(t, directOpen, "\t\tdrop\n")

		directPending, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:        "nebula0",
			Killswitch:    true,
			BlockIPv6:     true,
			DefaultAction: "direct",
			PendingSync:   true,
		})
		require.NoError(t, err)
		assert.Contains(t, directPending, "\t\tdrop\n")
	})

	t.Run("rejects unsafe interface names and /0 zero prefixes", func(t *testing.T) {
		_, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:     "nebula0;drop",
			Killswitch: true,
		})
		require.Error(t, err)

		_, err = generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:     "nebula0",
			Killswitch: false,
			BlockIPv6:  false,
		})
		require.Error(t, err)

		_, err = generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:      "nebula0",
			Killswitch:  true,
			BypassCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		})
		require.Error(t, err)

		_, err = generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:     "nebula0",
			Killswitch: true,
			DirectNets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		})
		require.Error(t, err)
	})
}

func TestLinuxVpnOS_CapabilitiesAndPreconditions(t *testing.T) {
	t.Run("Capabilities and Status reflect HasNFT and non-nil AppliedDNS", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		caps := d.Capabilities()
		assert.True(t, caps.Supported)
		assert.True(t, caps.RouteSupported)
		assert.True(t, caps.DNSSupported)
		assert.True(t, caps.KillswitchSupported)

		st := d.Status()
		assert.True(t, st.Supported)
		assert.True(t, st.KillswitchSupported)
		assert.True(t, st.DNSSupported)
		assert.NotNil(t, st.AppliedDNS)
		assert.Empty(t, st.AppliedDNS)
		assert.Equal(t, "192.168.0.1", st.ActiveGW)
		assert.Equal(t, "enp0s3", st.ActiveIface)

		b.hasNFT = false
		assert.False(t, d.Capabilities().KillswitchSupported)
		assert.False(t, d.Status().KillswitchSupported)
	})

	t.Run("missing nft rejects killswitch/BlockIPv6 but allows routes+DNS without firewall", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		b.hasNFT = false
		d := newTestLinuxDriver(t, b)

		err := d.Apply(vpnOSApplyRequest{
			TunDev:     "nebula0",
			Killswitch: true,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nft")

		err = d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		})
		require.NoError(t, err)
		assert.False(t, linuxFileExists(d.pfTokenPath()))
	})

	t.Run("non-root and unsafe TunDev rejected before any backend mutation", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		b.root = false
		d := newTestLinuxDriver(t, b)

		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
		})
		require.Error(t, err)
		assert.Empty(t, b.ops)

		b.root = true
		err = d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0;rm -rf /",
			DefaultViaTunnel: true,
		})
		require.Error(t, err)
		assert.Empty(t, b.ops)
	})
}

func TestLinuxVpnOS_FailClosedOrderingAndPolicy(t *testing.T) {
	t.Run("enforces exact fail-closed ordering: nft -> underlay -> state -> tunnel -> DNS", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		err := d.ApplyWithPolicy(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			Killswitch:       true,
			BlockIPv6:        true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
			SplitTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		}, vpnOSRoutePolicy{
			DefaultAction: "exit",
		})
		require.NoError(t, err)

		// Verify strict fail-closed ordering in backend calls.
		idxNFT := slices.Index(b.ops, "ApplyNFT")
		idxUnderlay := slices.Index(b.ops, "ReplaceUnderlayRoute:198.51.100.10/32->192.168.0.1@enp0s3")
		idxTunLow := slices.Index(b.ops, "ReplaceTunnelRoute:0.0.0.0/1@nebula0")
		idxTunHigh := slices.Index(b.ops, "ReplaceTunnelRoute:128.0.0.0/1@nebula0")
		idxSplit := slices.Index(b.ops, "ReplaceTunnelRoute:203.0.113.0/24@nebula0")
		idxDNS := slices.Index(b.ops, "ResolvedSetDNS:nebula0:1.1.1.1:default=true")

		require.GreaterOrEqual(t, idxNFT, 0)
		require.Greater(t, idxUnderlay, idxNFT, "nft must be applied before underlay routes")
		require.Greater(t, idxTunLow, idxUnderlay, "underlay routes must be applied before tunnel default routes")
		require.Greater(t, idxTunHigh, idxTunLow)
		require.Greater(t, idxSplit, idxTunHigh)
		require.Greater(t, idxDNS, idxSplit, "DNS must be applied after tunnel routes")

		// Verify pf.token sentinel and os_state.json permissions and visibility via hasVpnPanelPFToken.
		assert.True(t, hasVpnPanelPFToken(d.stateDir))
		tokenRaw, err := os.ReadFile(d.pfTokenPath())
		require.NoError(t, err)
		assert.Equal(t, linuxVpnPanelPFTokenContent, string(tokenRaw))

		tokenStat, err := os.Stat(d.pfTokenPath())
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), tokenStat.Mode().Perm())

		stateStat, err := os.Stat(d.statePath())
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), stateStat.Mode().Perm())

		dirStat, err := os.Stat(d.stateDir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), dirStat.Mode().Perm())

		// Empty Apply invokes Restore and cleans up everything.
		require.NoError(t, d.Apply(vpnOSApplyRequest{}))
		assert.False(t, hasVpnPanelPFToken(d.stateDir))
		assert.False(t, linuxFileExists(d.statePath()))
		assert.Contains(t, b.nftDeletedTables, linuxVpnPanelNFTTable)
		assert.Empty(t, b.routes)
	})

	t.Run("default_action direct forces BlockIPv6 and userspace direct_mode excludes SplitDirectCIDRs from underlay/bypass", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		req := vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			Killswitch:       true,
			BlockIPv6:        false, // must be forced true under default_action: direct
			BypassCIDRs:      []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			SplitDirectCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		}
		pol := vpnOSRoutePolicy{
			DefaultAction: "direct",
			DirectMode:    "userspace",
			DirectNets:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		}
		require.NoError(t, d.ApplyWithPolicy(req, pol))

		assert.True(t, d.Status().IPv6Blocked)
		assert.Contains(t, b.lastNFTScript, "meta nfproto ipv6 drop")
		assert.NotContains(t, b.lastNFTScript, "\t\tdrop\n")
		// In userspace direct_mode, 203.0.113.0/24 is in @direct_v4, NOT @bypass_v4 and NOT installed as underlay route.
		assert.Contains(t, b.lastNFTScript, "set direct_v4")
		assert.NotContains(t, b.ops, "ReplaceUnderlayRoute:203.0.113.0/24->192.168.0.1@enp0s3")
		assert.Contains(t, b.ops, "ReplaceUnderlayRoute:192.0.2.0/24->192.168.0.1@enp0s3")

		// Switching DirectSuppressed=true must immediately add fail-closed catch-all drop.
		pol.DirectSuppressed = true
		require.NoError(t, d.ApplyWithPolicy(req, pol))
		assert.Contains(t, b.lastNFTScript, "\t\tdrop\n")

		// Switching to direct_mode=os installs SplitDirectCIDRs into underlay routes and bypass_v4.
		b.ops = nil
		pol.DirectMode = "os"
		pol.DirectSuppressed = false
		pol.DirectNets = nil
		require.NoError(t, d.ApplyWithPolicy(req, pol))
		assert.Contains(t, b.ops, "ReplaceUnderlayRoute:203.0.113.0/24->192.168.0.1@enp0s3")
		assert.Contains(t, b.lastNFTScript, "203.0.113.0/24")
	})
}

func TestLinuxVpnOS_RollbackAndFailClosedPreservation(t *testing.T) {
	t.Run("partial underlay route failure cleans up route #1 on initial non-killswitch Apply", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		b.replaceUnderlayErr = func(dst netip.Prefix, _ netip.Addr, _ string) error {
			if dst.String() == "203.0.113.0/24" {
				return errors.New("netlink EHOSTUNREACH")
			}
			return nil
		}
		d := newTestLinuxDriver(t, b)

		err := d.Apply(vpnOSApplyRequest{
			TunDev: "nebula0",
			SplitDirectCIDRs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.0/24"),
				netip.MustParsePrefix("203.0.113.0/24"),
				netip.MustParsePrefix("192.168.0.50/32"), // covered by connected 192.168.0.0/24 -> skipped
			},
		})
		require.Error(t, err)
		assert.Contains(t, b.ops, "ReplaceUnderlayRoute:198.51.100.0/24->192.168.0.1@enp0s3")
		assert.Contains(t, b.ops, "DeleteUnderlayRoute:198.51.100.0/24@192.168.0.1")
		assert.NotContains(t, b.ops, "ReplaceUnderlayRoute:192.168.0.50/32->192.168.0.1@enp0s3")
		assert.Empty(t, b.routes)
	})

	t.Run("failed initial Apply with Killswitch stays fail-closed without deleting nft table", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		b.linksUp["nebula0"] = false
		d := newTestLinuxDriver(t, b)

		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			Killswitch:       true,
		})
		require.Error(t, err)
		assert.Empty(t, b.nftDeletedTables, "must not tear down nft killswitch on mid-sequence failure")
		assert.True(t, hasVpnPanelPFToken(d.stateDir))
		assert.True(t, d.state.NFTActive)
		assert.True(t, d.state.KillswitchOn)
	})

	t.Run("mid-sequence failure while active rolls back to lastAppliedReq", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		failDNS := false
		b.resolvedSetErr = func(_ string, servers []netip.Addr, _ bool) error {
			if failDNS && len(servers) > 0 && servers[0].String() == "9.9.9.9" {
				return errors.New("resolvectl failed")
			}
			return nil
		}
		d := newTestLinuxDriver(t, b)

		req1 := vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}
		require.NoError(t, d.Apply(req1))
		assert.Equal(t, []string{"1.1.1.1"}, d.Status().AppliedDNS)

		failDNS = true
		req2 := vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("9.9.9.9")},
		}
		require.Error(t, d.Apply(req2))
		assert.True(t, d.active)
		assert.Equal(t, []string{"1.1.1.1"}, d.Status().AppliedDNS)
		assert.Equal(t, []string{"1.1.1.1"}, b.resolvedSetCalls[len(b.resolvedSetCalls)-1].servers)
	})

	t.Run("rollback failure while KillswitchOn stays strictly fail-closed", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		req := vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			Killswitch:       true,
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
		}
		require.NoError(t, d.Apply(req))

		// Switch NIC and fail underlay add on both attempt and rollback.
		b.ops = nil
		b.gw = netip.MustParseAddr("172.20.10.1")
		b.gwIface = "wlan0"
		b.replaceUnderlayErr = func(dst netip.Prefix, _ netip.Addr, _ string) error {
			if dst.String() == "198.51.100.10/32" {
				return errors.New("network unreachable")
			}
			return nil
		}

		err := d.Apply(req)
		require.Error(t, err)
		assert.True(t, d.active)
		assert.True(t, d.state.NFTActive)
		assert.True(t, d.state.KillswitchOn)
		assert.True(t, d.state.DefaultRoutes)
		assert.Equal(t, "192.168.0.1", d.state.OrigGW)
		assert.Equal(t, "enp0s3", d.state.OrigIface)
		assert.Empty(t, b.nftDeletedTables)
		for _, op := range b.ops {
			assert.NotContains(t, op, "DeleteTunnelRoute:0.0.0.0/1")
			assert.NotContains(t, op, "DeleteTunnelRoute:128.0.0.0/1")
		}
	})
}

func TestLinuxVpnOS_InterfaceSwitchAndZeroFlap(t *testing.T) {
	t.Run("missing physical gateway returns errNoPhysicalGateway and keeps nft and tunnel routes intact", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		req := vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			Killswitch:       true,
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
		}
		require.NoError(t, d.Apply(req))
		gw, iface, ok := d.ProbePhysicalGateway()
		assert.True(t, ok)
		assert.Equal(t, "192.168.0.1", gw)
		assert.Equal(t, "enp0s3", iface)

		b.ops = nil
		b.gw = netip.Addr{}
		b.gwIface = ""
		_, _, ok = d.ProbePhysicalGateway()
		assert.False(t, ok)

		err := d.Apply(req)
		require.Error(t, err)
		assert.ErrorIs(t, err, errNoPhysicalGateway)
		assert.True(t, d.active)
		assert.True(t, d.state.KillswitchOn)
		assert.True(t, d.state.DefaultRoutes)
		assert.Equal(t, "192.168.0.1", d.state.OrigGW)
		assert.Equal(t, "enp0s3", d.state.OrigIface)
		assert.Empty(t, b.ops)
	})

	t.Run("NIC switch enp0s3 -> wlan0 preserves tunnel routes and TunDev DNS without flap, reroutes underlay", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		req := vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			Killswitch:       true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
			SplitTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		}
		require.NoError(t, d.Apply(req))
		assert.Contains(t, b.ops, "ReplaceTunnelRoute:0.0.0.0/1@nebula0")
		assert.Contains(t, b.ops, "ReplaceTunnelRoute:128.0.0.0/1@nebula0")
		assert.Contains(t, b.ops, "ReplaceTunnelRoute:203.0.113.0/24@nebula0")

		// Switch physical interface from enp0s3 -> wlan0 with same TunDev (nebula0).
		b.ops = nil
		b.gw = netip.MustParseAddr("172.20.10.1")
		b.gwIface = "wlan0"
		b.directLnk = []netip.Prefix{netip.MustParsePrefix("172.20.10.0/24")}

		require.NoError(t, d.Apply(req))

		// Underlay rerouted atomically; DNS on TunDev (nebula0) must NOT be reverted on physical NIC switch.
		assert.NotContains(t, b.ops, "ResolvedRevert:nebula0", "must not flap TunDev DNS on physical NIC switch")
		assert.Contains(t, b.ops, "ReplaceUnderlayRoute:198.51.100.10/32->172.20.10.1@wlan0")
		assert.Contains(t, b.ops, "ResolvedSetDNS:nebula0:1.1.1.1:default=true")

		assert.Equal(t, "172.20.10.1", d.state.OrigGW)
		assert.Equal(t, "wlan0", d.state.OrigIface)

		// Zero route flap on unchanged tunnel routes (0.0.0.0/1, 128.0.0.0/1, 203.0.113.0/24).
		for _, op := range b.ops {
			assert.NotContains(t, op, "0.0.0.0/1", "must not flap 0.0.0.0/1 on NIC switch")
			assert.NotContains(t, op, "128.0.0.0/1", "must not flap 128.0.0.0/1 on NIC switch")
			assert.NotContains(t, op, "203.0.113.0/24", "must not flap unchanged split-tunnel route on NIC switch")
		}
	})

	t.Run("NIC switch reverts physical iface DNS when resolved manages OrigIface, and leaves global /etc/resolv.conf backup untouched", func(t *testing.T) {
		// Case 1: systemd-resolved with !DefaultViaTunnel -> DNS is on physical OrigIface (enp0s3).
		b := newMockLinuxOSBackend()
		b.hasResolved = true
		d := newTestLinuxDriver(t, b)

		reqSplit := vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: false,
			SplitTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}
		require.NoError(t, d.Apply(reqSplit))
		assert.Equal(t, "enp0s3", d.state.DNSIface)

		// Switch enp0s3 -> wlan0: must revert old physical iface DNS before applying to wlan0.
		b.ops = nil
		b.gw = netip.MustParseAddr("172.20.10.1")
		b.gwIface = "wlan0"
		b.directLnk = []netip.Prefix{netip.MustParsePrefix("172.20.10.0/24")}
		require.NoError(t, d.Apply(reqSplit))

		idxRevert := slices.Index(b.ops, "ResolvedRevert:enp0s3")
		idxSetNew := slices.Index(b.ops, "ResolvedSetDNS:wlan0:1.1.1.1:default=false")
		require.GreaterOrEqual(t, idxRevert, 0, "must revert previous physical interface DNS")
		require.Greater(t, idxSetNew, idxRevert)
		assert.Equal(t, "wlan0", d.state.DNSIface)

		// Case 2: /etc/resolv.conf fallback -> NIC switch must NOT restore/re-snapshot global /etc/resolv.conf.
		b2 := newMockLinuxOSBackend()
		b2.hasResolved = false
		b2.resolvRaw = []byte("nameserver 192.0.2.53\n")
		d2 := newTestLinuxDriver(t, b2)

		reqResolv := vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}
		require.NoError(t, d2.Apply(reqResolv))
		assert.Equal(t, []string{"192.0.2.53"}, d2.state.SavedDNS)

		b2.ops = nil
		b2.gw = netip.MustParseAddr("172.20.10.1")
		b2.gwIface = "wlan0"
		b2.directLnk = []netip.Prefix{netip.MustParsePrefix("172.20.10.0/24")}
		require.NoError(t, d2.Apply(reqResolv))
		assert.NotContains(t, b2.ops, "ReadResolvConf", "must not re-snapshot /etc/resolv.conf on physical NIC switch")
		assert.Equal(t, []string{"192.0.2.53"}, d2.state.SavedDNS)
	})

	t.Run("narrow split-tunnel route inside connected LAN bypass is still installed and connected link is never deleted", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			BypassCIDRs:      []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")},
			SplitTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.0.64/30")},
		})
		require.NoError(t, err)
		assert.NotContains(t, b.ops, "ReplaceUnderlayRoute:192.168.0.0/24->192.168.0.1@enp0s3")
		assert.Contains(t, b.ops, "ReplaceTunnelRoute:192.168.0.64/30@nebula0")

		// Even if 192.168.0.0/24 somehow appeared in persisted UnderlayRoutes, Restore never deletes an exact direct link.
		d.state.UnderlayRoutes = append(d.state.UnderlayRoutes, "192.168.0.0/24")
		b.ops = nil
		require.NoError(t, d.Restore())
		for _, op := range b.ops {
			assert.NotContains(t, op, "DeleteUnderlayRoute:192.168.0.0/24")
		}
	})
}

func TestLinuxVpnOS_DNSManagement(t *testing.T) {
	t.Run("systemd-resolved uses TunDev with ~. when DefaultViaTunnel=true and physical iface without ~. when false", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		b.hasResolved = true
		d := newTestLinuxDriver(t, b)

		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9")},
		}))
		require.Len(t, b.resolvedSetCalls, 1)
		assert.Equal(t, mockResolvedSetCall{
			iface:        "nebula0",
			servers:      []string{"1.1.1.1", "9.9.9.9"},
			defaultRoute: true,
		}, b.resolvedSetCalls[0])

		// Switch to split-only (DefaultViaTunnel: false): reverts nebula0, configures enp0s3 without ~.
		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: false,
			SplitTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}))
		assert.Contains(t, b.resolvedReverted, "nebula0")
		assert.Equal(t, mockResolvedSetCall{
			iface:        "enp0s3",
			servers:      []string{"1.1.1.1"},
			defaultRoute: false,
		}, b.resolvedSetCalls[len(b.resolvedSetCalls)-1])

		// Restore reverts enp0s3.
		require.NoError(t, d.Restore())
		assert.Equal(t, "enp0s3", b.resolvedReverted[len(b.resolvedReverted)-1])
		assert.False(t, d.Status().DNSActive)
	})

	t.Run("/etc/resolv.conf fallback backs up regular file and restores exact bytes", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		b.hasResolved = false
		origContent := []byte("search example.test\nnameserver 192.0.2.53\n")
		b.resolvRaw = origContent
		d := newTestLinuxDriver(t, b)

		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}))
		assert.True(t, linuxFileExists(d.resolvBackupPath()))
		assert.Equal(t, []string{"192.0.2.53"}, d.state.SavedDNS)
		assert.Contains(t, string(b.resolvRaw), "nameserver 1.1.1.1\n")

		require.NoError(t, d.Restore())
		assert.Equal(t, string(origContent), string(b.resolvRaw))
		assert.False(t, linuxFileExists(d.resolvBackupPath()))
	})

	t.Run("/etc/resolv.conf fallback preserves and restores original symlink target", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		b.hasResolved = false
		b.resolvSymlink = "../run/NetworkManager/resolv.conf"
		b.resolvRaw = []byte("nameserver 192.0.2.53\n")
		d := newTestLinuxDriver(t, b)

		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}))
		assert.Equal(t, "../run/NetworkManager/resolv.conf", d.state.SavedResolvSymlink)
		assert.Empty(t, b.resolvSymlink)
		assert.Contains(t, string(b.resolvRaw), "nameserver 1.1.1.1\n")

		require.NoError(t, d.Restore())
		assert.Equal(t, "../run/NetworkManager/resolv.conf", b.resolvSymlink)
		assert.Equal(t, []string{"../run/NetworkManager/resolv.conf"}, b.resolvSymlinkRest)
	})

	t.Run("Always-On restart adopts os_state.json and never overwrites SavedDNS or resolv.conf.bak", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, linuxVpnPanelPFTokenName), []byte(linuxVpnPanelPFTokenContent), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, linuxVpnPanelResolvBackupName), []byte("nameserver 192.0.2.53\n"), 0o600))
		persisted, err := json.Marshal(linuxPersistedState{
			OrigGW:            "192.168.0.1",
			OrigIface:         "enp0s3",
			DNSMode:           linuxDNSModeResolvConf,
			SavedDNS:          []string{"192.0.2.53"},
			SavedResolvBackup: true,
			DNSModified:       true,
			AppliedDNS:        []string{"1.1.1.1"},
			NFTActive:         true,
			KillswitchOn:      true,
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, linuxVpnPanelStateName), persisted, 0o600))

		b := newMockLinuxOSBackend()
		b.hasResolved = false
		b.resolvRaw = []byte("nameserver 1.1.1.1\n") // currently holding VPN DNS from prior run
		d := newLinuxVpnOSDriverWithBackend(test.NewLogger(), stateDir, b)

		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			Killswitch:       true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}))
		assert.Equal(t, []string{"192.0.2.53"}, d.state.SavedDNS)
		assert.NotContains(t, b.ops, "ReadResolvConf", "must preserve original backup instead of re-reading VPN DNS")
		assert.Equal(t, 0, b.conntrackFlushes, "adopting active killswitch must not unnecessarily flush conntrack")

		require.NoError(t, d.Restore())
		assert.Equal(t, "nameserver 192.0.2.53\n", string(b.resolvRaw))
	})

	t.Run("linuxResolvConfUsesResolved detects systemd-resolved symlinks and 127.0.0.53 stub", func(t *testing.T) {
		assert.True(t, linuxResolvConfUsesResolved("../run/systemd/resolve/stub-resolv.conf", ""))
		assert.True(t, linuxResolvConfUsesResolved("/run/systemd/resolve/resolv.conf", ""))
		assert.True(t, linuxResolvConfUsesResolved("", "nameserver 127.0.0.53\noptions edns0\n"))
		assert.False(t, linuxResolvConfUsesResolved("../run/NetworkManager/resolv.conf", "nameserver 192.0.2.53\n"))
		assert.False(t, linuxResolvConfUsesResolved("", "# nameserver 127.0.0.53\nnameserver 192.0.2.53\n"))
	})
}

func TestLinuxVpnOS_ConntrackTransitions(t *testing.T) {
	b := newMockLinuxOSBackend()
	b.flushConntrackErr = errors.New("conntrack unavailable") // must be strictly non-fatal
	d := newTestLinuxDriver(t, b)

	req := vpnOSApplyRequest{
		TunDev:           "nebula0",
		DefaultViaTunnel: true,
		Killswitch:       true,
		BlockIPv6:        true,
	}
	pol1 := vpnOSRoutePolicy{
		DefaultAction: "direct",
		DirectNets:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.0/24")},
	}
	// Initial killswitch activation triggers best-effort FlushConntrack (non-fatal).
	require.NoError(t, d.ApplyWithPolicy(req, pol1))
	assert.Equal(t, 1, b.conntrackFlushes)

	// Re-apply identical policy: zero conntrack calls.
	b.conntrackFlushes = 0
	b.conntrackDeleted = nil
	require.NoError(t, d.ApplyWithPolicy(req, pol1))
	assert.Equal(t, 0, b.conntrackFlushes)
	assert.Empty(t, b.conntrackDeleted)

	// Move 198.51.100.0/24 from direct -> via: targeted conntrack delete only, no full flush.
	pol2 := vpnOSRoutePolicy{
		DefaultAction: "direct",
		DirectNets:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		ViaNets:       []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}
	require.NoError(t, d.ApplyWithPolicy(req, pol2))
	assert.Equal(t, 0, b.conntrackFlushes)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, b.conntrackDeleted)

	// Tighten default_action direct -> exit: triggers FlushConntrack.
	b.conntrackDeleted = nil
	pol3 := vpnOSRoutePolicy{
		DefaultAction: "exit",
		DirectNets:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
	require.NoError(t, d.ApplyWithPolicy(req, pol3))
	assert.Equal(t, 1, b.conntrackFlushes)
}

func TestLinuxVpnOS_Recover(t *testing.T) {
	t.Run("no-op when stateDir is clean", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		b.root = false
		d := newTestLinuxDriver(t, b)
		require.NoError(t, d.Recover())
		assert.Empty(t, b.ops)
	})

	t.Run("requires root when artifacts exist and cleans up even with corrupt os_state.json", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, linuxVpnPanelPFTokenName), []byte(linuxVpnPanelPFTokenContent), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, linuxVpnPanelStateName), []byte("{corrupt json"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, linuxVpnPanelResolvBackupName), []byte("nameserver 192.0.2.53\n"), 0o600))

		b := newMockLinuxOSBackend()
		b.root = false
		b.hasResolved = false
		b.resolvRaw = []byte("nameserver 1.1.1.1\n")
		// Seed an orphaned proto-198 route plus a foreign proto-197 (direct_fwd) route that MUST NOT be deleted.
		b.routes = []linuxRouteInfo{
			{
				Dst:      netip.MustParsePrefix("198.51.100.10/32"),
				GW:       netip.MustParseAddr("192.168.0.1"),
				Iface:    "enp0s3",
				Protocol: linuxVpnPanelRouteProto,
			},
			{
				Dst:      netip.MustParsePrefix("203.0.113.0/24"),
				GW:       netip.MustParseAddr("192.168.0.1"),
				Iface:    "enp0s3",
				Protocol: 197, // direct_fwd route protocol: must remain untouched
			},
		}
		d := newLinuxVpnOSDriverWithBackend(test.NewLogger(), stateDir, b)

		// Non-root Recover must error and preserve pf.token.
		require.Error(t, d.Recover())
		assert.True(t, linuxFileExists(d.pfTokenPath()))

		// Root Recover cleans nft table, orphaned proto-198 route, resolv.conf.bak, pf.token, os_state.json.
		b.root = true
		require.NoError(t, d.Recover())
		assert.Contains(t, b.nftDeletedTables, linuxVpnPanelNFTTable)
		assert.False(t, linuxFileExists(d.pfTokenPath()))
		assert.False(t, linuxFileExists(d.statePath()))
		assert.False(t, linuxFileExists(d.resolvBackupPath()))
		assert.Equal(t, "nameserver 192.0.2.53\n", string(b.resolvRaw))
		// Orphaned proto-198 route deleted; foreign proto-197 route untouched!
		require.Len(t, b.routes, 1)
		assert.Equal(t, 197, b.routes[0].Protocol)
	})

	t.Run("DeleteNFTTable error during Restore keeps pf.token and os_state.json for subsequent Recover", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "nebula0",
			DefaultViaTunnel: true,
			Killswitch:       true,
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
		}))
		assert.True(t, hasVpnPanelPFToken(d.stateDir))
		assert.True(t, linuxFileExists(d.statePath()))

		// Simulate transient nft delete error (e.g. EPERM/EBUSY, not missing table).
		b.deleteNFTErr = errors.New("nft delete failed: EBUSY")
		err := d.Restore()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "EBUSY")
		assert.True(t, hasVpnPanelPFToken(d.stateDir), "pf.token must remain on disk while nft table is still active")
		assert.True(t, linuxFileExists(d.statePath()), "os_state.json must remain on disk while nft table is still active")
		assert.True(t, d.state.NFTActive)
		assert.True(t, d.state.KillswitchOn)

		// Fresh driver Recover() succeeds once nft delete works and removes both files.
		b.deleteNFTErr = nil
		d2 := newLinuxVpnOSDriverWithBackend(test.NewLogger(), d.stateDir, b)
		require.NoError(t, d2.Recover())
		assert.False(t, hasVpnPanelPFToken(d.stateDir))
		assert.False(t, linuxFileExists(d.statePath()))
	})
}

func TestLinuxVpnOS_DirectDNSUpstreamsAndSyncDirectDynamic(t *testing.T) {
	t.Run("DirectDNSUpstreams rule ordering and IPv6 filtering", func(t *testing.T) {
		script, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:        "nebula0",
			Killswitch:    true,
			BlockIPv6:     false,
			DefaultAction: "exit",
			UnderlayGW:    netip.MustParseAddr("192.168.0.1"),
			PeerCIDRs:     []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
			ViaStaticNets: []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
			DirectDNSUpstreams: []netip.Addr{
				netip.MustParseAddr("8.8.8.8"),
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("0.0.0.0"),
				netip.MustParseAddr("2606:4700:4700::1111"),
				netip.MustParseAddr("1.1.1.1"),
			},
		})
		require.NoError(t, err)
		v4Rule := `oifname != "nebula0" ip daddr { 1.1.1.1, 8.8.8.8 } meta l4proto { udp, tcp } th dport 53 meta skuid 0 accept`
		v6Rule := `oifname != "nebula0" ip6 daddr { 2606:4700:4700::1111 } meta l4proto { udp, tcp } th dport 53 meta skuid 0 accept`
		assert.Contains(t, script, v4Rule)
		assert.Contains(t, script, v6Rule)
		assert.Less(t, strings.Index(script, "@peers_v4 accept"), strings.Index(script, v4Rule))
		assert.Less(t, strings.Index(script, v4Rule), strings.Index(script, "@via_static_v4 drop"))

		// BlockIPv6=true omits IPv6 direct DNS rule.
		scriptV4Only, err := generateLinuxNFTRuleset(linuxNFTConfig{
			TunDev:             "nebula0",
			Killswitch:         true,
			BlockIPv6:          true,
			DefaultAction:      "direct",
			UnderlayGW:         netip.MustParseAddr("192.168.0.1"),
			DirectDNSUpstreams: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")},
		})
		require.NoError(t, err)
		assert.Contains(t, scriptV4Only, `oifname != "nebula0" ip daddr { 1.1.1.1 } meta l4proto { udp, tcp } th dport 53 meta skuid 0 accept`)
		assert.NotContains(t, scriptV4Only, "2606:4700:4700::1111")
	})

	t.Run("SyncDirectDynamic add, no-op skip, remove conntrack, empty flush, /0 reject, error retry", func(t *testing.T) {
		b := newMockLinuxOSBackend()
		d := newTestLinuxDriver(t, b)

		// Inactive driver is a no-op.
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")}))
		assert.Empty(t, b.nftScripts)

		req := vpnOSApplyRequest{
			TunDev:             "nebula0",
			DefaultViaTunnel:   true,
			Killswitch:         true,
			ManageDNS:          true,
			DNSServers:         []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			DirectDNSUpstreams: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}
		pol := vpnOSRoutePolicy{
			DefaultAction: "exit",
		}
		require.NoError(t, d.ApplyWithPolicy(req, pol))
		require.Len(t, b.nftScripts, 1)
		assert.Contains(t, b.lastNFTScript, `oifname != "nebula0" ip daddr { 1.1.1.1 } meta l4proto { udp, tcp } th dport 53 meta skuid 0 accept`)

		// Empty sync when already empty is a no-op.
		require.NoError(t, d.SyncDirectDynamic(nil))
		assert.Len(t, b.nftScripts, 1)

		// /0 prefix is rejected without touching nft.
		require.Error(t, d.SyncDirectDynamic([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}))
		assert.Len(t, b.nftScripts, 1)

		// Add dynamic prefixes (with unmasked/dup/v6 while BlockIPv6=false).
		b.conntrackFlushes = 0
		b.conntrackDeleted = nil
		b.ops = nil
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("203.0.113.9/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("198.51.100.7/32"),
		}))
		require.Len(t, b.nftScripts, 2)
		assert.Contains(t, b.lastNFTScript, "set direct_dyn_v4")
		assert.Contains(t, b.lastNFTScript, "203.0.113.0/24")
		assert.Contains(t, b.lastNFTScript, "198.51.100.7")
		assert.Contains(t, b.lastNFTScript, `oifname != "nebula0" ip daddr { 1.1.1.1 }`)
		assert.Equal(t, []string{"ApplyNFT"}, b.ops, "SyncDirectDynamic must not touch routes or DNS")
		assert.Equal(t, 0, b.conntrackFlushes)

		// Identical normalized set is skipped as no-op.
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("198.51.100.7/32"),
			netip.MustParsePrefix("203.0.113.42/24"),
		}))
		assert.Len(t, b.nftScripts, 2)

		// Remove 198.51.100.7/32 -> targeted conntrack delete.
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"),
		}))
		require.Len(t, b.nftScripts, 3)
		assert.NotContains(t, b.lastNFTScript, "198.51.100.7")
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}, b.conntrackDeleted)

		// Error during ApplyNFT must NOT advance lastDirectDynamic; retry must run and succeed.
		b.conntrackDeleted = nil
		b.applyNFTErr = errors.New("nft failed")
		err := d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("192.0.2.55/32"),
		})
		require.Error(t, err)
		assert.Len(t, b.nftScripts, 3)

		b.applyNFTErr = nil
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("192.0.2.55/32"),
		}))
		require.Len(t, b.nftScripts, 4)
		assert.Contains(t, b.lastNFTScript, "192.0.2.55")

		// Empty flush removes direct_dyn_v4 and kills remaining dynamic conntrack states; second flush is a no-op.
		b.conntrackDeleted = nil
		require.NoError(t, d.SyncDirectDynamic(nil))
		require.Len(t, b.nftScripts, 5)
		assert.NotContains(t, b.lastNFTScript, "set direct_dyn_v4")
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("192.0.2.55/32"),
			netip.MustParsePrefix("203.0.113.0/24"),
		}, b.conntrackDeleted)

		require.NoError(t, d.SyncDirectDynamic(nil))
		assert.Len(t, b.nftScripts, 5)
	})
}
