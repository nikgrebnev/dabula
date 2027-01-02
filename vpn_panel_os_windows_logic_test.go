package nebula

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockWinRouteKey struct {
	luid    uint64
	dst     netip.Prefix
	nextHop netip.Addr
}

type mockWindowsOSBackend struct {
	mu sync.Mutex

	admin bool
	ifs   map[string]winInterfaceInfo
	gw    winPhysicalGateway
	gwErr error

	routes        []winIPv4Route
	dnsByLUID     map[uint64]winDNSConfig
	wfpSpecs      []winWFPFilterSpec
	wfpRemoved    int
	resolverFlush int
	ops           []string

	failApplyWFP   error
	failRemoveWFP  error
	failAddRoute   func(luid uint64, dst netip.Prefix, nextHop netip.Addr) error
	failGetDNS     error
	failSetDNS     func(luid uint64, servers []netip.Addr) error
	failListRoutes error
}

func newMockWindowsOSBackend() *mockWindowsOSBackend {
	gwAddr := netip.MustParseAddr("192.0.2.1")
	return &mockWindowsOSBackend{
		admin: true,
		ifs: map[string]winInterfaceInfo{
			"Nebula": {
				LUID:    1001,
				IfIndex: 15,
				Alias:   "Nebula",
				Desc:    "Wintun Userspace Tunnel",
				Up:      true,
			},
			"Wi-Fi": {
				LUID:    2001,
				IfIndex: 7,
				Alias:   "Wi-Fi",
				Desc:    "Intel Wi-Fi 6E",
				Up:      true,
			},
			"Ethernet 2": {
				LUID:    2002,
				IfIndex: 8,
				Alias:   "Ethernet 2",
				Desc:    "USB Gigabit Ethernet",
				Up:      true,
			},
		},
		gw: winPhysicalGateway{
			GW:      gwAddr,
			LUID:    2001,
			IfIndex: 7,
			Alias:   "Wi-Fi",
			Desc:    "Intel Wi-Fi 6E",
		},
		routes: []winIPv4Route{
			// Physical default route (must never be deleted — direct_fwd_dialer_windows.go relies on it!)
			{LUID: 2001, Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: gwAddr, Metric: 25},
			// Directly-connected LAN subnet (on-link)
			{LUID: 2001, Destination: netip.MustParsePrefix("192.0.2.0/24"), NextHop: netip.IPv4Unspecified(), OnLink: true, Metric: 256},
		},
		dnsByLUID: map[uint64]winDNSConfig{
			2001: {WasDHCP: true},
			2002: {Servers: []netip.Addr{netip.MustParseAddr("198.51.100.53")}, WasDHCP: false},
			1001: {WasDHCP: true},
		},
	}
}

func (m *mockWindowsOSBackend) IsAdmin() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.admin
}

func (m *mockWindowsOSBackend) ResolveInterface(alias string) (winInterfaceInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if info, ok := m.ifs[alias]; ok {
		return info, nil
	}
	for _, info := range m.ifs {
		if strings.EqualFold(info.Alias, alias) {
			return info, nil
		}
	}
	return winInterfaceInfo{}, fmt.Errorf("interface %q not found", alias)
}

func (m *mockWindowsOSBackend) ProbePhysicalGateway(excludeLUID uint64, excludeAlias string) (winPhysicalGateway, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gwErr != nil {
		return winPhysicalGateway{}, m.gwErr
	}
	if m.gw.LUID == 0 || (excludeLUID != 0 && m.gw.LUID == excludeLUID) || (excludeAlias != "" && strings.EqualFold(m.gw.Alias, excludeAlias)) {
		return winPhysicalGateway{}, errors.New("no physical gateway")
	}
	return m.gw, nil
}

func (m *mockWindowsOSBackend) ListIPv4Routes() ([]winIPv4Route, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failListRoutes != nil {
		return nil, m.failListRoutes
	}
	return slices.Clone(m.routes), nil
}

func (m *mockWindowsOSBackend) AddIPv4Route(luid uint64, dst netip.Prefix, nextHop netip.Addr, metric uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dst = dst.Masked()
	nextHop = nextHop.Unmap()
	m.ops = append(m.ops, fmt.Sprintf("route-add:%d:%s:%s", luid, dst, nextHop))
	if m.failAddRoute != nil {
		if err := m.failAddRoute(luid, dst, nextHop); err != nil {
			return err
		}
	}
	for _, r := range m.routes {
		if r.LUID == luid && r.Destination == dst && r.NextHop == nextHop {
			return nil
		}
	}
	m.routes = append(m.routes, winIPv4Route{
		LUID:        luid,
		Destination: dst,
		NextHop:     nextHop,
		Metric:      metric,
		OnLink:      nextHop.IsUnspecified(),
	})
	return nil
}

func (m *mockWindowsOSBackend) DeleteIPv4Route(luid uint64, dst netip.Prefix, nextHop netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dst = dst.Masked()
	nextHop = nextHop.Unmap()
	m.ops = append(m.ops, fmt.Sprintf("route-del:%d:%s:%s", luid, dst, nextHop))
	m.routes = slices.DeleteFunc(m.routes, func(r winIPv4Route) bool {
		return r.LUID == luid && r.Destination == dst && r.NextHop == nextHop
	})
	return nil
}

func (m *mockWindowsOSBackend) GetIPv4DNS(luid uint64) (winDNSConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ops = append(m.ops, fmt.Sprintf("dns-get:%d", luid))
	if m.failGetDNS != nil {
		return winDNSConfig{}, m.failGetDNS
	}
	cfg := m.dnsByLUID[luid]
	cfg.Servers = slices.Clone(cfg.Servers)
	return cfg, nil
}

func (m *mockWindowsOSBackend) SetIPv4DNS(luid uint64, servers []netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	strs := make([]string, len(servers))
	for i, s := range servers {
		strs[i] = s.String()
	}
	m.ops = append(m.ops, fmt.Sprintf("dns-set:%d:%s", luid, strings.Join(strs, ",")))
	if m.failSetDNS != nil {
		if err := m.failSetDNS(luid, servers); err != nil {
			return err
		}
	}
	m.dnsByLUID[luid] = winDNSConfig{Servers: slices.Clone(servers), WasDHCP: len(servers) == 0}
	return nil
}

func (m *mockWindowsOSBackend) FlushIPv4DNS(luid uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ops = append(m.ops, fmt.Sprintf("dns-flush:%d", luid))
	m.dnsByLUID[luid] = winDNSConfig{WasDHCP: true}
	return nil
}

func (m *mockWindowsOSBackend) FlushResolverCache() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resolverFlush++
	m.ops = append(m.ops, "dns-cache-flush")
	return nil
}

func (m *mockWindowsOSBackend) ApplyWFP(spec winWFPFilterSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ops = append(m.ops, "wfp-apply")
	if m.failApplyWFP != nil {
		return m.failApplyWFP
	}
	m.wfpSpecs = append(m.wfpSpecs, spec)
	return nil
}

func (m *mockWindowsOSBackend) RemoveWFP() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ops = append(m.ops, "wfp-remove")
	if m.failRemoveWFP != nil {
		return m.failRemoveWFP
	}
	m.wfpRemoved++
	return nil
}

func (m *mockWindowsOSBackend) hasRoute(luid uint64, cidr, nh string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	dst := netip.MustParsePrefix(cidr).Masked()
	nextHop := netip.MustParseAddr(nh).Unmap()
	for _, r := range m.routes {
		if r.LUID == luid && r.Destination == dst && r.NextHop == nextHop {
			return true
		}
	}
	return false
}

func newTestWindowsDriver(t *testing.T, backend *mockWindowsOSBackend) *windowsVpnOSDriver {
	t.Helper()
	return newWindowsVpnOSDriverWithBackend(test.NewLogger(), t.TempDir(), backend)
}

func TestWindowsVpnOSDriver_CapabilitiesAndStatus(t *testing.T) {
	b := newMockWindowsOSBackend()
	d := newTestWindowsDriver(t, b)

	caps := d.Capabilities()
	assert.Equal(t, vpnOSCapabilities{
		Supported:           true,
		KillswitchSupported: true,
		DNSSupported:        true,
		RouteSupported:      true,
	}, caps)

	st := d.Status()
	assert.True(t, st.Supported)
	assert.True(t, st.KillswitchSupported)
	assert.True(t, st.DNSSupported)
	require.NotNil(t, st.AppliedDNS, "AppliedDNS must never be nil")
	assert.Empty(t, st.AppliedDNS)
	assert.Equal(t, "192.0.2.1", st.ActiveGW)
	assert.Equal(t, "Wi-Fi", st.ActiveIface)
	assert.Equal(t, "Intel Wi-Fi 6E", st.ActiveService)

	gw, iface, ok := d.ProbePhysicalGateway()
	assert.True(t, ok)
	assert.Equal(t, "192.0.2.1", gw)
	assert.Equal(t, "Wi-Fi", iface)
}

func TestWindowsVpnOSDriver_ValidationAndPrivileges(t *testing.T) {
	t.Run("accepts Windows interface names with spaces and punctuation, rejects control chars and empty", func(t *testing.T) {
		assert.True(t, isValidWindowsInterfaceAlias("Nebula"))
		assert.True(t, isValidWindowsInterfaceAlias("Wi-Fi"))
		assert.True(t, isValidWindowsInterfaceAlias("Ethernet 2"))
		assert.True(t, isValidWindowsInterfaceAlias("Dabula (Wintun) v1.0"))
		assert.True(t, isValidWindowsInterfaceAlias("Local Area Connection* 12"))

		assert.False(t, isValidWindowsInterfaceAlias(""))
		assert.False(t, isValidWindowsInterfaceAlias("   "))
		assert.False(t, isValidWindowsInterfaceAlias("Nebula\x00evil"))
		assert.False(t, isValidWindowsInterfaceAlias("Nebula\nInject"))
		assert.False(t, isValidWindowsInterfaceAlias(strings.Repeat("a", winMaxAliasLen+1)))
	})

	t.Run("non-admin Apply rejected before any OS calls", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		b.admin = false
		d := newTestWindowsDriver(t, b)
		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
			Killswitch:       true,
		})
		require.Error(t, err)
		assert.Empty(t, b.ops)
		assert.Contains(t, d.Status().LastError, "Administrator")
	})

	t.Run("missing physical gateway returns wrapped errNoPhysicalGateway", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		b.gwErr = errors.New("no default route")
		d := newTestWindowsDriver(t, b)
		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
			Killswitch:       true,
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, errNoPhysicalGateway)
		assert.Empty(t, b.wfpSpecs)
	})

	t.Run("down TUN interface fails before touching WFP or routes", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		tun := b.ifs["Nebula"]
		tun.Up = false
		b.ifs["Nebula"] = tun
		d := newTestWindowsDriver(t, b)

		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
			Killswitch:       true,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not up")
		assert.Empty(t, b.ops)
	})
}

func TestWindowsVpnOSDriver_SelectPhysicalGateway(t *testing.T) {
	ifs := []winInterfaceInfo{
		{LUID: 1001, IfIndex: 12, Alias: "Nebula", Desc: "Wintun", Up: true},
		{LUID: 2001, IfIndex: 5, Alias: "Wi-Fi", Desc: "Wi-Fi Adapter", Up: true},
		{LUID: 2002, IfIndex: 6, Alias: "Ethernet 2", Desc: "USB NIC", Up: true},
		{LUID: 2003, IfIndex: 7, Alias: "Disconnected", Desc: "Down NIC", Up: false},
	}
	ipifMetrics := map[uint64]uint32{
		1001: 0,
		2001: 25,
		2002: 10,
		2003: 1,
	}
	routes := []winIPv4Route{
		{LUID: 1001, Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("198.51.100.1"), Metric: 0},
		{LUID: 2003, Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("192.0.2.254"), Metric: 1},
		{LUID: 2001, Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("192.0.2.1"), Metric: 10},
		{LUID: 2002, Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("203.0.113.1"), Metric: 5},
		{LUID: 2002, Destination: netip.MustParsePrefix("203.0.113.0/24"), NextHop: netip.IPv4Unspecified(), OnLink: true, Metric: 1},
		{LUID: 2001, Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("127.0.0.1"), Loopback: true, Metric: 0},
	}

	gw, ok := selectWindowsPhysicalGateway(routes, ipifMetrics, ifs, 1001, "Nebula")
	require.True(t, ok)
	assert.Equal(t, uint64(2002), gw.LUID)
	assert.Equal(t, "Ethernet 2", gw.Alias)
	assert.Equal(t, netip.MustParseAddr("203.0.113.1"), gw.GW)

	// Excluding both UP physical NICs leaves no valid gateway.
	_, ok = selectWindowsPhysicalGateway(routes[:2], ipifMetrics, ifs, 1001, "Nebula")
	assert.False(t, ok)
}

func TestWindowsVpnOSDriver_FullApplyOrderAndRestore(t *testing.T) {
	b := newMockWindowsOSBackend()
	d := newTestWindowsDriver(t, b)

	req := vpnOSApplyRequest{
		TunDev:           "Nebula",
		DefaultViaTunnel: true,
		Killswitch:       true,
		BlockIPv6:        true,
		ManageDNS:        true,
		DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")},
		BypassCIDRs:      []netip.Prefix{netip.MustParsePrefix("192.0.2.50/32"), netip.MustParsePrefix("198.51.100.0/24")},
		UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32")},
		SplitTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/16")},
		SplitDirectCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")},
	}
	policy := vpnOSRoutePolicy{
		DefaultAction:     "exit",
		DirectMode:        "route",
		ViaStaticNets:     []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
		DirectDynamicNets: []netip.Prefix{netip.MustParsePrefix("203.0.113.99/32")},
		DirectNets:        []netip.Prefix{netip.MustParsePrefix("198.51.100.64/26")},
		ViaNets:           []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")},
	}

	require.NoError(t, d.ApplyWithPolicy(req, policy))

	// Verify fail-closed order: WFP applied BEFORE underlay routes, tunnel routes, and DNS.
	wfpIdx := slices.Index(b.ops, "wfp-apply")
	underlayIdx := slices.Index(b.ops, "route-add:2001:203.0.113.10/32:192.0.2.1")
	tunDefaultIdx := slices.Index(b.ops, "route-add:1001:0.0.0.0/1:0.0.0.0")
	dnsIdx := slices.Index(b.ops, "dns-set:2001:1.1.1.1,8.8.8.8")
	require.GreaterOrEqual(t, wfpIdx, 0)
	require.Greater(t, underlayIdx, wfpIdx, "WFP must be applied before underlay routes")
	require.Greater(t, tunDefaultIdx, underlayIdx, "underlay routes must be applied before tunnel split-default")
	require.Greater(t, dnsIdx, tunDefaultIdx, "tunnel routes must be applied before DNS")

	// Physical 0.0.0.0/0 route must remain untouched (direct_fwd_dialer_windows.go requirement).
	assert.True(t, b.hasRoute(2001, "0.0.0.0/0", "192.0.2.1"))
	// On-link LAN 192.0.2.50/32 is covered by connected 192.0.2.0/24 -> skipped as underlay gateway route.
	assert.False(t, b.hasRoute(2001, "192.0.2.50/32", "192.0.2.1"))
	assert.True(t, b.hasRoute(2001, "198.51.100.0/24", "192.0.2.1"))
	assert.True(t, b.hasRoute(2001, "203.0.113.10/32", "192.0.2.1"))
	assert.True(t, b.hasRoute(2001, "198.51.100.128/25", "192.0.2.1"))
	// Split-default and split-tunnel routes exist on TUN LUID.
	assert.True(t, b.hasRoute(1001, "0.0.0.0/1", "0.0.0.0"))
	assert.True(t, b.hasRoute(1001, "128.0.0.0/1", "0.0.0.0"))
	assert.True(t, b.hasRoute(1001, "198.18.0.0/16", "0.0.0.0"))
	// DNS set on both physical and TUN adapters + resolver cache flushed.
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}, b.dnsByLUID[2001].Servers)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}, b.dnsByLUID[1001].Servers)
	assert.Equal(t, 1, b.resolverFlush)

	// Sentinel pf.token and os_state.json written.
	assert.True(t, hasVpnPanelPFToken(d.stateDir))
	assert.Equal(t, winPFTokenPrefix+winWFPProviderGUIDString, readWinPFToken(d.pfTokenPath()))
	assert.True(t, winFileExists(d.statePath()))

	st := d.Status()
	assert.True(t, st.KillswitchActive)
	assert.True(t, st.IPv6Blocked)
	assert.True(t, st.DNSActive)
	assert.Equal(t, []string{"1.1.1.1", "8.8.8.8"}, st.AppliedDNS)

	// Restore cleans tunnel routes, owned underlay routes, DNS (back to DHCP via Flush), WFP, and state files.
	require.NoError(t, d.Restore())
	assert.False(t, b.hasRoute(1001, "0.0.0.0/1", "0.0.0.0"))
	assert.False(t, b.hasRoute(1001, "128.0.0.0/1", "0.0.0.0"))
	assert.False(t, b.hasRoute(1001, "198.18.0.0/16", "0.0.0.0"))
	assert.False(t, b.hasRoute(2001, "203.0.113.10/32", "192.0.2.1"))
	assert.True(t, b.hasRoute(2001, "0.0.0.0/0", "192.0.2.1"), "physical default route must NEVER be deleted")
	assert.True(t, b.hasRoute(2001, "192.0.2.0/24", "0.0.0.0"), "on-link LAN route must NEVER be deleted")
	assert.True(t, b.dnsByLUID[2001].WasDHCP)
	assert.True(t, b.dnsByLUID[1001].WasDHCP)
	assert.Equal(t, 1, b.wfpRemoved)
	assert.Equal(t, 2, b.resolverFlush)
	assert.False(t, hasVpnPanelPFToken(d.stateDir))
	assert.False(t, winFileExists(d.statePath()))
}

func TestWindowsVpnOSDriver_WFPPrecedenceAndEncoding(t *testing.T) {
	t.Run("strictly descending weights match macOS PF precedence", func(t *testing.T) {
		spec, err := buildWindowsWFPFilterSpec(
			vpnOSApplyRequest{
				TunDev:           "Nebula",
				DefaultViaTunnel: true,
				Killswitch:       true,
				BlockIPv6:        true,
				BypassCIDRs:      []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
				UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32")},
				SplitDirectCIDRs: []netip.Prefix{netip.MustParsePrefix("198.18.1.0/24")},
			},
			vpnOSRoutePolicy{
				DefaultAction:     "exit",
				DirectMode:        "route",
				ViaStaticNets:     []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
				DirectDynamicNets: []netip.Prefix{netip.MustParsePrefix("203.0.113.50/32")},
				DirectNets:        []netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")},
				ViaNets:           []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")},
			},
			netip.MustParseAddr("192.0.2.1"),
			1001,
		)
		require.NoError(t, err)

		// Verify rules are emitted in non-increasing weight order across all 11 precedence tiers.
		prevWeight := uint8(255)
		weightsByLabel := make(map[string]uint8)
		for _, r := range spec.Rules {
			assert.LessOrEqual(t, r.Weight, prevWeight, "rule %q weight %d broke descending order after %d", r.Name, r.Weight, prevWeight)
			prevWeight = r.Weight
			weightsByLabel[r.Name] = r.Weight

			// direct_dynamic, direct_nets, via_static_nets, via_nets MUST be outbound-only (never RecvAccept).
			if strings.Contains(r.Name, "direct_dynamic") || strings.Contains(r.Name, "direct_nets") ||
				strings.Contains(r.Name, "via_static_nets") || strings.Contains(r.Name, "via_nets") {
				assert.Equal(t, winWFPLayerConnectV4, r.Layer, "rule %q must be outbound-only", r.Name)
			}
		}

		assert.Greater(t, weightsByLabel["Permit loopback out v4"], weightsByLabel["Block all IPv6 out"])
		assert.Greater(t, weightsByLabel["Block all IPv6 out"], weightsByLabel["Permit TUN out v4"])
		assert.Greater(t, weightsByLabel["Permit TUN out v4"], weightsByLabel["Permit DHCPv4 out"])
		assert.Greater(t, weightsByLabel["Permit DHCPv4 out"], weightsByLabel["Permit bypass_nets out v4"])
		assert.Greater(t, weightsByLabel["Permit bypass_nets out v4"], weightsByLabel["Permit nebula_peers out v4"])
		assert.Greater(t, weightsByLabel["Permit nebula_peers out v4"], weightsByLabel["Block via_static_nets out v4"])
		assert.Greater(t, weightsByLabel["Block via_static_nets out v4"], weightsByLabel["Permit direct_dynamic out v4"])
		assert.Greater(t, weightsByLabel["Permit direct_dynamic out v4"], weightsByLabel["Permit direct_nets out v4"])
		assert.Greater(t, weightsByLabel["Permit direct_nets out v4"], weightsByLabel["Block via_nets out v4"])
		assert.Greater(t, weightsByLabel["Block via_nets out v4"], weightsByLabel["Block all outbound v4"])
	})

	t.Run("default_action direct forces BlockIPv6 and omits catch-all unless PendingSync or DirectSuppressed", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		d := newTestWindowsDriver(t, b)
		req := vpnOSApplyRequest{
			TunDev:           "Nebula",
			Killswitch:       true,
			BlockIPv6:        false, // must be forced true
			SplitDirectCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		}
		require.NoError(t, d.ApplyWithPolicy(req, vpnOSRoutePolicy{
			DefaultAction: "direct",
			DirectMode:    "userspace",
		}))
		require.Len(t, b.wfpSpecs, 1)
		spec := b.wfpSpecs[0]
		assert.True(t, spec.BlockIPv6)
		assert.True(t, d.Status().IPv6Blocked)
		// Userspace direct_mode must NOT install SplitDirectCIDRs as OS underlay routes or bypass_nets.
		assert.False(t, b.hasRoute(2001, "198.51.100.0/24", "192.0.2.1"))
		for _, r := range spec.Rules {
			assert.NotEqual(t, winWFPWeightCatchAll, r.Weight, "direct mode without pendingSync must not install catch-all block")
			if strings.Contains(r.Name, "bypass_nets") {
				assert.NotContains(t, r.Prefixes, netip.MustParsePrefix("198.51.100.0/24"))
			}
		}

		// With DirectSuppressed=true, catch-all block MUST be active.
		require.NoError(t, d.ApplyWithPolicy(req, vpnOSRoutePolicy{
			DefaultAction:    "direct",
			DirectMode:       "userspace",
			DirectSuppressed: true,
		}))
		require.Len(t, b.wfpSpecs, 2)
		hasCatchAll := false
		for _, r := range b.wfpSpecs[1].Rules {
			if r.Weight == winWFPWeightCatchAll && r.Layer == winWFPLayerConnectV4 && r.Action == winWFPActionBlock {
				hasCatchAll = true
			}
		}
		assert.True(t, hasCatchAll, "DirectSuppressed under default_action=direct must install catch-all block")
	})

	t.Run("chunks >512 prefixes into multiple filters at same weight and rejects /0", func(t *testing.T) {
		many := make([]netip.Prefix, 0, 600)
		for i := range 600 {
			a := byte(i / 256)
			b := byte(i % 256)
			many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, a, b}), 32))
		}
		spec, err := buildWindowsWFPFilterSpec(
			vpnOSApplyRequest{TunDev: "Nebula", Killswitch: true, BlockIPv6: true},
			vpnOSRoutePolicy{DefaultAction: "exit", DirectNets: many},
			netip.MustParseAddr("192.0.2.1"),
			1001,
		)
		require.NoError(t, err)
		var chunks int
		var total int
		for _, r := range spec.Rules {
			if strings.HasPrefix(r.Name, "Permit direct_nets") {
				chunks++
				total += len(r.Prefixes)
				assert.LessOrEqual(t, len(r.Prefixes), winMaxWFPChunkSize)
				assert.Equal(t, winWFPWeightDirectNets, r.Weight)
			}
		}
		assert.Equal(t, 2, chunks)
		assert.Equal(t, 600, total)

		_, err = buildWindowsWFPFilterSpec(
			vpnOSApplyRequest{
				TunDev:      "Nebula",
				Killswitch:  true,
				BypassCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			},
			vpnOSRoutePolicy{DefaultAction: "exit"},
			netip.MustParseAddr("192.0.2.1"),
			1001,
		)
		require.Error(t, err)
	})

	t.Run("IPv4 FWP_V4_ADDR_AND_MASK uses host byte order", func(t *testing.T) {
		addr, mask, ok := encodeWinWFPv4AddrMask(netip.MustParsePrefix("198.51.100.77/24"))
		require.True(t, ok)
		assert.Equal(t, uint32(0xC6336400), addr)
		assert.Equal(t, uint32(0xFFFFFF00), mask)

		addr, mask, ok = encodeWinWFPv4AddrMask(netip.MustParsePrefix("203.0.113.5/32"))
		require.True(t, ok)
		assert.Equal(t, uint32(0xCB007105), addr)
		assert.Equal(t, uint32(0xFFFFFFFF), mask)

		_, _, ok = encodeWinWFPv4AddrMask(netip.MustParsePrefix("0.0.0.0/0"))
		assert.False(t, ok)
	})
}

func TestWindowsVpnOSDriver_InterfaceSwitchDNSAndTunnelPreservation(t *testing.T) {
	b := newMockWindowsOSBackend()
	// Wi-Fi starts with static DNS so we can verify exact static restoration on interface switch.
	b.dnsByLUID[2001] = winDNSConfig{
		Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		WasDHCP: false,
	}
	d := newTestWindowsDriver(t, b)

	req := vpnOSApplyRequest{
		TunDev:           "Nebula",
		DefaultViaTunnel: true,
		Killswitch:       true,
		ManageDNS:        true,
		DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32")},
		SplitTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/16")},
	}
	require.NoError(t, d.Apply(req))
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, b.dnsByLUID[2001].Servers)

	// Switch physical underlay from Wi-Fi (2001) to Ethernet 2 (2002).
	b.ops = nil
	b.gw = winPhysicalGateway{
		GW:      netip.MustParseAddr("203.0.113.1"),
		LUID:    2002,
		IfIndex: 8,
		Alias:   "Ethernet 2",
		Desc:    "USB Gigabit Ethernet",
	}
	b.routes = append(b.routes, winIPv4Route{
		LUID: 2002, Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("203.0.113.1"), Metric: 10,
	})

	require.NoError(t, d.Apply(req))

	// Previous physical NIC (Wi-Fi 2001) must have its original static DNS restored.
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.53")}, b.dnsByLUID[2001].Servers)
	// New physical NIC (Ethernet 2, 2002) now has VPN DNS while its prior static DNS is saved.
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, b.dnsByLUID[2002].Servers)
	assert.Equal(t, []string{"198.51.100.53"}, d.state.SavedDNS)
	// Underlay peer route moved to Ethernet 2 (2002) and deleted from Wi-Fi (2001).
	assert.False(t, b.hasRoute(2001, "203.0.113.10/32", "192.0.2.1"))
	assert.True(t, b.hasRoute(2002, "203.0.113.10/32", "203.0.113.1"))
	// Tunnel routes must NOT flap when TunDev/TunLUID did not change.
	for _, op := range b.ops {
		assert.NotContains(t, op, "route-add:1001:0.0.0.0/1", "split-default must be preserved in-place on underlay switch")
		assert.NotContains(t, op, "route-add:1001:198.18.0.0/16", "unchanged split-tunnel route must be preserved in-place")
	}

	// Restore brings Ethernet 2 back to its saved static DNS 198.51.100.53.
	require.NoError(t, d.Restore())
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.53")}, b.dnsByLUID[2002].Servers)
}

func TestWindowsVpnOSDriver_AlwaysOnAdoptionAndRollback(t *testing.T) {
	t.Run("fresh driver adopts os_state.json preserving SavedDNS without overwriting", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		// Current live DNS on Wi-Fi is already VPN DNS from previous Always-On run.
		b.dnsByLUID[2001] = winDNSConfig{Servers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, WasDHCP: false}

		stateDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, vpnPanelPFTokenFile), []byte(winPFTokenPrefix+winWFPProviderGUIDString+"\n"), 0o600))
		rawState, err := json.Marshal(windowsPersistedState{
			OrigGW:       "192.0.2.1",
			OrigIface:    "Wi-Fi",
			OrigService:  "Intel Wi-Fi 6E",
			OrigLUID:     2001,
			SavedDNS:     []string{"192.0.2.53"},
			DNSModified:  true,
			DNSLUID:      2001,
			AppliedDNS:   []string{"1.1.1.1"},
			WFPActive:    true,
			KillswitchOn: true,
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, winStateName), rawState, 0o600))

		d := newWindowsVpnOSDriverWithBackend(test.NewLogger(), stateDir, b)
		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
			Killswitch:       true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}))
		assert.Equal(t, []string{"192.0.2.53"}, d.state.SavedDNS)
		for _, op := range b.ops {
			assert.NotContains(t, op, "dns-get:2001", "adopted DNSModified state must not re-snapshot VPN DNS as original")
		}
	})

	t.Run("mid-sequence failure while active rolls back to lastAppliedReq", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		d := newTestWindowsDriver(t, b)

		req1 := vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
			Killswitch:       true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}
		require.NoError(t, d.Apply(req1))

		b.failSetDNS = func(_ uint64, servers []netip.Addr) error {
			if len(servers) > 0 && servers[0] == netip.MustParseAddr("9.9.9.9") {
				return errors.New("dns apply rejected")
			}
			return nil
		}
		req2 := req1.clone()
		req2.DNSServers = []netip.Addr{netip.MustParseAddr("9.9.9.9")}

		require.Error(t, d.Apply(req2))
		assert.True(t, d.active)
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, b.dnsByLUID[2001].Servers)
		assert.Equal(t, []string{"1.1.1.1"}, d.Status().AppliedDNS)
		assert.Equal(t, 0, b.wfpRemoved, "killswitch must stay fail-closed across rollback")
	})

	t.Run("initial killswitch Apply failing after WFP stays fail-closed without removing WFP", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		b.failAddRoute = func(luid uint64, dst netip.Prefix, _ netip.Addr) error {
			if luid == 1001 && dst == netip.MustParsePrefix("0.0.0.0/1") {
				return errors.New("route failed")
			}
			return nil
		}
		d := newTestWindowsDriver(t, b)
		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
			Killswitch:       true,
		})
		require.Error(t, err)
		assert.Equal(t, 0, b.wfpRemoved, "initial killswitch failure must stay fail-closed")
		assert.True(t, hasVpnPanelPFToken(d.stateDir))
		assert.True(t, winFileExists(d.statePath()))
	})

	t.Run("initial non-killswitch Apply failing rolls back partial underlay route", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		b.failAddRoute = func(_ uint64, dst netip.Prefix, _ netip.Addr) error {
			if dst == netip.MustParsePrefix("203.0.113.0/24") {
				return errors.New("route #2 failed")
			}
			return nil
		}
		d := newTestWindowsDriver(t, b)
		err := d.Apply(vpnOSApplyRequest{
			TunDev: "Nebula",
			SplitDirectCIDRs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.0/24"),
				netip.MustParsePrefix("203.0.113.0/24"),
			},
		})
		require.Error(t, err)
		assert.False(t, b.hasRoute(2001, "198.51.100.0/24", "192.0.2.1"), "partial route #1 must be cleaned up")
	})

	t.Run("partial split-default failure on initial Apply cleans up 0.0.0.0/1 and tracks state on fail-closed", func(t *testing.T) {
		// Non-killswitch: 0.0.0.0/1 succeeds, 128.0.0.0/1 fails -> restoreLocked deletes 0.0.0.0/1 on TunLUID.
		b := newMockWindowsOSBackend()
		b.failAddRoute = func(luid uint64, dst netip.Prefix, _ netip.Addr) error {
			if luid == 1001 && dst == netip.MustParsePrefix("128.0.0.0/1") {
				return errors.New("second half failed")
			}
			return nil
		}
		d := newTestWindowsDriver(t, b)
		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
		})
		require.Error(t, err)
		assert.False(t, b.hasRoute(1001, "0.0.0.0/1", "0.0.0.0"), "partial 0.0.0.0/1 must be deleted on rollback")
		assert.False(t, d.state.DefaultRoutes)

		// Killswitch fail-closed: 0.0.0.0/1 succeeds, 128.0.0.0/1 fails -> persisted state records DefaultRoutes and TunLUID so Restore cleans up 0.0.0.0/1.
		b2 := newMockWindowsOSBackend()
		b2.failAddRoute = func(luid uint64, dst netip.Prefix, _ netip.Addr) error {
			if luid == 1001 && dst == netip.MustParsePrefix("128.0.0.0/1") {
				return errors.New("second half failed")
			}
			return nil
		}
		d2 := newTestWindowsDriver(t, b2)
		err = d2.Apply(vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
			Killswitch:       true,
		})
		require.Error(t, err)
		assert.True(t, d2.state.DefaultRoutes)
		assert.Equal(t, uint64(1001), d2.state.TunLUID)
		assert.True(t, b2.hasRoute(1001, "0.0.0.0/1", "0.0.0.0"))

		require.NoError(t, d2.Restore())
		assert.False(t, b2.hasRoute(1001, "0.0.0.0/1", "0.0.0.0"), "Restore must remove partially installed 0.0.0.0/1")
	})

	t.Run("pf.token write failure on initial WFP activation rolls back WFP", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		stateDir := t.TempDir()
		// Create a directory at pf.token path so atomic rename fails deterministically.
		require.NoError(t, os.MkdirAll(filepath.Join(stateDir, vpnPanelPFTokenFile), 0o700))

		d := newWindowsVpnOSDriverWithBackend(test.NewLogger(), stateDir, b)
		err := d.Apply(vpnOSApplyRequest{
			TunDev:     "Nebula",
			Killswitch: true,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "write WFP token")
		assert.Equal(t, 1, b.wfpRemoved, "initial WFP activation must roll back WFP when pf.token write fails")
		assert.False(t, d.state.WFPActive)
		assert.False(t, d.state.KillswitchOn)
	})

	t.Run("empty Apply invokes Restore", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		d := newTestWindowsDriver(t, b)
		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "Nebula",
			DefaultViaTunnel: true,
			Killswitch:       true,
		}))
		require.NoError(t, d.Apply(vpnOSApplyRequest{}))
		assert.Equal(t, 1, b.wfpRemoved)
		assert.False(t, d.Status().KillswitchActive)
		assert.False(t, hasVpnPanelPFToken(d.stateDir))
	})
}

func TestWindowsVpnOSDriver_RecoverAndCheckExternalIP(t *testing.T) {
	t.Run("Recover requires admin when token exists, and cleans up even with corrupt os_state.json", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, vpnPanelPFTokenFile), []byte(winPFTokenPrefix+winWFPProviderGUIDString+"\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, winStateName), []byte("{corrupt json"), 0o600))

		b := newMockWindowsOSBackend()
		b.admin = false
		d := newWindowsVpnOSDriverWithBackend(test.NewLogger(), stateDir, b)
		require.Error(t, d.Recover())
		assert.True(t, hasVpnPanelPFToken(stateDir), "non-admin Recover must not remove pf.token")

		b.admin = true
		require.NoError(t, d.Recover())
		assert.Equal(t, 1, b.wfpRemoved)
		assert.False(t, hasVpnPanelPFToken(stateDir))
		assert.False(t, winFileExists(d.statePath()))
	})

	t.Run("Recover as admin with missing state files still cleans orphaned WFP filters by deterministic GUID", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		d := newTestWindowsDriver(t, b)
		require.NoError(t, d.Recover())
		assert.Equal(t, 1, b.wfpRemoved)
	})

	t.Run("CheckExternalIP queries endpoints", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("203.0.113.42\n"))
		}))
		defer srv.Close()

		orig := defaultExternalIPEndpoints
		defaultExternalIPEndpoints = []string{srv.URL}
		defer func() { defaultExternalIPEndpoints = orig }()

		d := newTestWindowsDriver(t, newMockWindowsOSBackend())
		res := d.CheckExternalIP(context.Background())
		assert.Empty(t, res.Error)
		assert.Equal(t, "203.0.113.42", res.IP)
	})
}

func TestWindowsVpnOS_DirectDNSUpstreamsAndSyncDirectDynamic(t *testing.T) {
	t.Run("DirectDNSUpstreams WFP weight ordering and IPv6 filtering", func(t *testing.T) {
		spec, err := buildWindowsWFPFilterSpec(
			vpnOSApplyRequest{
				TunDev:        "Nebula",
				Killswitch:    true,
				BlockIPv6:     false,
				UnderlayPeers: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
				DirectDNSUpstreams: []netip.Addr{
					netip.MustParseAddr("8.8.8.8"),
					netip.MustParseAddr("1.1.1.1"),
					netip.MustParseAddr("127.0.0.1"),
					netip.MustParseAddr("0.0.0.0"),
					netip.MustParseAddr("2606:4700:4700::1111"),
					netip.MustParseAddr("1.1.1.1"),
				},
			},
			vpnOSRoutePolicy{
				DefaultAction: "exit",
				ViaStaticNets: []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
			},
			netip.MustParseAddr("192.0.2.1"),
			1001,
		)
		require.NoError(t, err)

		var dnsRules []winWFPRule
		var peerW, viaStaticW uint8
		for _, r := range spec.Rules {
			if r.Kind == winWFPRuleDirectDNS {
				dnsRules = append(dnsRules, r)
			}
			if r.Name == "Permit nebula_peers out v4" {
				peerW = r.Weight
			}
			if r.Name == "Block via_static_nets out v4" {
				viaStaticW = r.Weight
			}
		}
		require.Len(t, dnsRules, 4, "expected UDP/TCP for v4 and v6")
		for _, r := range dnsRules {
			assert.Equal(t, winWFPActionPermit, r.Action)
			assert.Equal(t, winWFPWeightDirectDNS, r.Weight)
			assert.Equal(t, uint16(53), r.RemotePort)
			assert.Greater(t, peerW, r.Weight)
			assert.Greater(t, r.Weight, viaStaticW)
			assert.True(t, r.Layer == winWFPLayerConnectV4 || r.Layer == winWFPLayerConnectV6, "direct DNS rules must be outbound-only")
		}
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("1.1.1.1/32"),
			netip.MustParsePrefix("8.8.8.8/32"),
		}, dnsRules[0].Prefixes)
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("2606:4700:4700::1111/128"),
		}, dnsRules[2].Prefixes)

		// BlockIPv6=true omits IPv6 direct DNS rules.
		specV4, err := buildWindowsWFPFilterSpec(
			vpnOSApplyRequest{
				TunDev:             "Nebula",
				Killswitch:         true,
				BlockIPv6:          true,
				DirectDNSUpstreams: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")},
			},
			vpnOSRoutePolicy{DefaultAction: "direct"},
			netip.MustParseAddr("192.0.2.1"),
			1001,
		)
		require.NoError(t, err)
		var v4DNS int
		for _, r := range specV4.Rules {
			if r.Kind == winWFPRuleDirectDNS {
				assert.Equal(t, winWFPLayerConnectV4, r.Layer)
				v4DNS++
			}
		}
		assert.Equal(t, 2, v4DNS)
	})

	t.Run("SyncDirectDynamic add, no-op skip, remove, empty flush, /0 reject, error retry", func(t *testing.T) {
		b := newMockWindowsOSBackend()
		d := newTestWindowsDriver(t, b)

		// Inactive driver is a no-op.
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")}))
		assert.Empty(t, b.wfpSpecs)

		req := vpnOSApplyRequest{
			TunDev:             "Nebula",
			DefaultViaTunnel:   true,
			Killswitch:         true,
			ManageDNS:          true,
			DNSServers:         []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			DirectDNSUpstreams: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}
		require.NoError(t, d.ApplyWithPolicy(req, vpnOSRoutePolicy{DefaultAction: "exit"}))
		require.Len(t, b.wfpSpecs, 1)

		// Empty sync when already empty is a no-op.
		require.NoError(t, d.SyncDirectDynamic(nil))
		assert.Len(t, b.wfpSpecs, 1)

		// /0 prefix is rejected.
		require.Error(t, d.SyncDirectDynamic([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}))
		assert.Len(t, b.wfpSpecs, 1)

		// Add prefixes -> atomic WFP re-apply without touching routes or DNS.
		b.ops = nil
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("203.0.113.9/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("198.51.100.7/32"),
		}))
		require.Len(t, b.wfpSpecs, 2)
		assert.Equal(t, []string{"wfp-apply"}, b.ops)
		hasDyn := func(spec winWFPFilterSpec) []netip.Prefix {
			for _, r := range spec.Rules {
				if r.Weight == winWFPWeightDirectDynamic {
					return r.Prefixes
				}
			}
			return nil
		}
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("198.51.100.7/32"),
			netip.MustParsePrefix("203.0.113.0/24"),
		}, hasDyn(b.wfpSpecs[1]))

		// Identical normalized set is skipped as no-op.
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("198.51.100.7/32"),
			netip.MustParsePrefix("203.0.113.42/24"),
		}))
		assert.Len(t, b.wfpSpecs, 2)

		// Remove 198.51.100.7/32.
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"),
		}))
		require.Len(t, b.wfpSpecs, 3)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, hasDyn(b.wfpSpecs[2]))

		// Error during ApplyWFP must NOT advance lastDirectDynamic; retry succeeds.
		b.failApplyWFP = errors.New("wfp failed")
		err := d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("192.0.2.55/32"),
		})
		require.Error(t, err)
		assert.Len(t, b.wfpSpecs, 3)

		b.failApplyWFP = nil
		require.NoError(t, d.SyncDirectDynamic([]netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("192.0.2.55/32"),
		}))
		require.Len(t, b.wfpSpecs, 4)
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("192.0.2.55/32"),
			netip.MustParsePrefix("203.0.113.0/24"),
		}, hasDyn(b.wfpSpecs[3]))

		// Empty flush removes direct_dynamic rules; second flush is a no-op.
		require.NoError(t, d.SyncDirectDynamic(nil))
		require.Len(t, b.wfpSpecs, 5)
		assert.Nil(t, hasDyn(b.wfpSpecs[4]))

		require.NoError(t, d.SyncDirectDynamic(nil))
		assert.Len(t, b.wfpSpecs, 5)
	})
}
