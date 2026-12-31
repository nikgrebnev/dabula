//go:build darwin

package nebula

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/routetable"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPF_RouteSetsAnchorExitAndDirectModes(t *testing.T) {
	t.Run("default_action exit renders strict killswitch with route_sets and dual-stack when IPv6 allowed", func(t *testing.T) {
		conf, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:            "utun7",
			Killswitch:        true,
			BlockIPv6:         false,
			DefaultAction:     "exit",
			UnderlayGW:        netip.MustParseAddr("192.168.0.1"),
			BypassCIDRs:       []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24"), netip.MustParsePrefix("2001:db8:1::/48")},
			PeerCIDRs:         []netip.Prefix{netip.MustParsePrefix("135.181.91.94/32"), netip.MustParsePrefix("2001:db8:2::1/128")},
			DirectNets:        []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:3::/48")},
			DirectNetsFile:    "/tmp/pf_direct_nets.table",
			ViaStaticNets:     []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			ViaStaticNetsFile: "/tmp/pf_via_static_nets.table",
			ViaNets:           []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			ViaNetsFile:       "/tmp/pf_via_nets.table",
		})
		require.NoError(t, err)

		// set limit table-entries right after set skip on lo0.
		assert.Contains(t, conf, "set skip on lo0\nset limit table-entries 200000\n")
		// Inline const for small tables; persist file (no const) for large/dynamic tables; memory-only direct_dynamic.
		assert.Contains(t, conf, "table <bypass_nets> const { 192.168.0.0/24, 192.168.0.1/32, 2001:db8:1::/48 }")
		assert.Contains(t, conf, "table <nebula_peers> const { 135.181.91.94/32, 2001:db8:2::1/128 }")
		assert.Contains(t, conf, "table <direct_dynamic> persist\n")
		assert.NotContains(t, conf, "table <direct_dynamic> persist file")
		assert.Contains(t, conf, `table <direct_nets> persist file "/tmp/pf_direct_nets.table"`)
		assert.Contains(t, conf, `table <via_static_nets> persist file "/tmp/pf_via_static_nets.table"`)
		assert.Contains(t, conf, `table <via_nets> persist file "/tmp/pf_via_nets.table"`)
		assert.NotContains(t, conf, "table <direct_nets> const")
		assert.NotContains(t, conf, "table <via_static_nets> const")
		assert.NotContains(t, conf, "table <via_nets> const")

		// Dual-stack pass on utun7 when BlockIPv6=false.
		assert.Contains(t, conf, "pass quick on utun7 inet all keep state\n")
		assert.Contains(t, conf, "pass quick on utun7 inet6 all keep state\n")
		assert.NotContains(t, conf, "block drop quick on utun7 inet6 all")
		assert.NotContains(t, conf, "block drop out quick inet6 all")

		// NEVER pass in for <direct_dynamic> or <direct_nets>.
		assert.NotContains(t, conf, "pass in quick inet from <direct_dynamic>")
		assert.NotContains(t, conf, "pass in quick inet from <direct_nets>")
		assert.NotContains(t, conf, "pass in quick inet6 from <direct_dynamic>")
		assert.NotContains(t, conf, "pass in quick inet6 from <direct_nets>")

		// Strict ordering checks.
		idxPeers := strings.Index(conf, "pass out quick inet to <nebula_peers> keep state")
		idxViaStatic := strings.Index(conf, "block drop out quick inet to <via_static_nets>")
		idxDirectDyn := strings.Index(conf, "pass out quick inet to <direct_dynamic> keep state")
		idxDirectNets := strings.Index(conf, "pass out quick inet to <direct_nets> keep state")
		idxViaNets := strings.Index(conf, "block drop out quick inet to <via_nets>")
		idxBlockAll := strings.Index(conf, "block drop out quick all")

		require.Positive(t, idxPeers)
		assert.Less(t, idxPeers, idxViaStatic)
		assert.Less(t, idxViaStatic, idxDirectDyn)
		assert.Less(t, idxDirectDyn, idxDirectNets)
		assert.Less(t, idxDirectNets, idxViaNets)
		assert.Less(t, idxViaNets, idxBlockAll)
	})

	t.Run("default_action direct requires BlockIPv6 and enforces exact rule order", func(t *testing.T) {
		_, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:        "utun7",
			Killswitch:    true,
			BlockIPv6:     false,
			DefaultAction: "direct",
		})
		require.Error(t, err)

		conf, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:            "utun7",
			Killswitch:        true,
			BlockIPv6:         true,
			DefaultAction:     "direct",
			PendingSync:       false,
			UnderlayGW:        netip.MustParseAddr("192.168.0.1"),
			BypassCIDRs:       []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")},
			PeerCIDRs:         []netip.Prefix{netip.MustParsePrefix("135.181.91.94/32")},
			ViaStaticNetsFile: "/tmp/pf_via_static_nets.table",
			DirectNetsFile:    "/tmp/pf_direct_nets.table",
			ViaNetsFile:       "/tmp/pf_via_nets.table",
		})
		require.NoError(t, err)

		idxV6Tun := strings.Index(conf, "block drop quick on utun7 inet6 all")
		idxV6Out := strings.Index(conf, "block drop out quick inet6 all")
		idxTunV4 := strings.Index(conf, "pass quick on utun7 inet all keep state")
		idxDHCP := strings.Index(conf, "pass out quick inet proto udp from any port 68 to any port 67")
		idxBypass := strings.Index(conf, "pass out quick inet to <bypass_nets> keep state")
		idxPeers := strings.Index(conf, "pass out quick inet to <nebula_peers> keep state")
		idxViaStatic := strings.Index(conf, "block drop out quick inet to <via_static_nets>")
		idxDirectDyn := strings.Index(conf, "pass out quick inet to <direct_dynamic> keep state")
		idxDirectNets := strings.Index(conf, "pass out quick inet to <direct_nets> keep state")
		idxViaNets := strings.Index(conf, "block drop out quick inet to <via_nets>")

		require.Positive(t, idxV6Tun)
		assert.Less(t, idxV6Tun, idxV6Out)
		assert.Less(t, idxV6Out, idxTunV4)
		assert.Less(t, idxTunV4, idxDHCP)
		assert.Less(t, idxDHCP, idxBypass)
		assert.Less(t, idxBypass, idxPeers)
		assert.Less(t, idxPeers, idxViaStatic)
		assert.Less(t, idxViaStatic, idxDirectDyn)
		assert.Less(t, idxDirectDyn, idxDirectNets)
		assert.Less(t, idxDirectNets, idxViaNets)

		// No catch-all block when pending_sync is false under default_action: direct.
		assert.NotContains(t, conf, "block drop out quick all")
	})

	t.Run("default_action direct with pending_sync emits fail-closed block drop out quick all", func(t *testing.T) {
		conf, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:         "utun7",
			Killswitch:     true,
			BlockIPv6:      true,
			DefaultAction:  "direct",
			PendingSync:    true,
			UnderlayGW:     netip.MustParseAddr("192.168.0.1"),
			DirectNetsFile: "/tmp/pf_direct_nets.table",
			ViaNetsFile:    "/tmp/pf_via_nets.table",
		})
		require.NoError(t, err)
		assert.Contains(t, conf, "block drop out quick all")
	})

	t.Run("set limit table-entries scales to 3x total entries when large", func(t *testing.T) {
		conf, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:             "utun7",
			Killswitch:         true,
			BlockIPv6:          true,
			DefaultAction:      "exit",
			DirectDynamicCount: 100000,
		})
		require.NoError(t, err)
		assert.Contains(t, conf, "set limit table-entries 300000\n")
	})
}

func TestPF_RouteSetSubtractionAndLayer3LPM(t *testing.T) {
	t.Run("Layer 3 LPM preserves more-specific static via inside broader static direct and pins DNS", func(t *testing.T) {
		routes := []ExitSplitRoute{
			{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Direct: true},
			{CIDR: netip.MustParsePrefix("198.51.100.128/25"), Via: netip.MustParseAddr("10.42.0.10")},
			{CIDR: netip.MustParsePrefix("198.51.100.192/26"), Direct: true},
		}
		pinnedDNS := []netip.Addr{netip.MustParseAddr("1.1.1.1")}

		direct, via := computeLayer3StaticSplitPFTables(routes, pinnedDNS, false)
		directLite := prefixesToBartLite(direct)
		viaLite := prefixesToBartLite(via)

		assert.True(t, directLite.Contains(netip.MustParseAddr("198.51.100.10")))
		assert.False(t, viaLite.Contains(netip.MustParseAddr("198.51.100.10")))

		assert.True(t, viaLite.Contains(netip.MustParseAddr("198.51.100.130")))
		assert.False(t, directLite.Contains(netip.MustParseAddr("198.51.100.130")))

		assert.True(t, directLite.Contains(netip.MustParseAddr("198.51.100.200")))
		assert.False(t, viaLite.Contains(netip.MustParseAddr("198.51.100.200")))

		assert.True(t, viaLite.Contains(netip.MustParseAddr("1.1.1.1")))
	})

	t.Run("Layer 5 route_sets priority subtraction and blocking pending_sync suppression", func(t *testing.T) {
		sets := []routeSetPFInput{
			{
				Name:     "higher-via",
				Action:   "via",
				Loaded:   true,
				Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")},
			},
			{
				Name:     "active-direct",
				Action:   "direct",
				Loaded:   true,
				Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
			},
			{
				Name:     "blocking-unloaded",
				Action:   "via",
				Optional: false,
				Loaded:   false,
			},
			{
				Name:     "suppressed-direct",
				Action:   "direct",
				Loaded:   true,
				Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			},
		}
		directNets, viaNets, err := computeRouteSetPFTables(sets, false)
		require.NoError(t, err)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")}, directNets)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")}, viaNets)
	})

	t.Run("collectUnderlayPrefixesWithConfig includes literal sync_agent cp_url IP", func(t *testing.T) {
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString("sync_agent:\n  enabled: true\n  control_plane_url: \"https://185.51.63.89:8443\"\n"))
		got := collectUnderlayPrefixesWithConfig(nil, c, false)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("185.51.63.89/32")}, got)

		cHost := config.NewC(test.NewLogger())
		require.NoError(t, cHost.LoadString("sync_agent:\n  enabled: true\n  control_plane_url: \"https://cp.example.com:8443\"\n"))
		assert.Empty(t, collectUnderlayPrefixesWithConfig(nil, cHost, false))
	})
}

func TestDarwinPF_DisableCleansTableFilesAndKillsDirectDynamic(t *testing.T) {
	var cmds []string
	pfEnabled := false
	d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		switch {
		case name == "route" && len(args) >= 3 && args[1] == "get":
			return "gateway: 192.168.0.1\ninterface: en0\n", nil
		case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
			return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
		case name == "netstat":
			return "192.168.0/24       link#14            UCS            en0\n", nil
		case name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "info":
			if pfEnabled {
				return "Status: Enabled\n", nil
			}
			return "Status: Disabled\n", nil
		case name == "pfctl" && len(args) >= 2 && args[0] == "-E":
			pfEnabled = true
			return "pf enabled\nToken : 445566\n", nil
		}
		return "", nil
	})

	req := vpnOSApplyRequest{
		TunDev:           "utun7",
		DefaultViaTunnel: true,
		Killswitch:       true,
		BlockIPv6:        false, // forced true on darwin under default_action: direct
		UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("135.181.91.94/32")},
		SplitDirectCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}
	policy := vpnOSRoutePolicy{
		DefaultAction:     "direct",
		DirectMode:        "userspace",
		DirectNets:        []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		ViaStaticNets:     []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
		ViaNets:           []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		DirectDynamicNets: []netip.Prefix{netip.MustParsePrefix("192.0.2.5/32")},
	}
	require.NoError(t, d.ApplyWithPolicy(req, policy))

	// Under direct_mode=userspace, SplitDirectCIDRs must NOT be installed as kernel underlay routes.
	assert.NotContains(t, cmds, "route -n add -net 198.51.100.0/24 192.168.0.1")
	assert.Contains(t, cmds, "route -n add -net 135.181.91.94/32 192.168.0.1")
	// <direct_dynamic> populated via pfctl -T replace.
	assert.Contains(t, cmds, "pfctl -t direct_dynamic -T replace 192.0.2.5/32")
	// IPv6 block enforced under default_action: direct on macOS.
	assert.True(t, d.state.IPv6Blocked)

	// Table files exist in stateDir with 0o600 permissions inside 0o700 dir.
	for _, p := range []string{d.pfDirectNetsPath(), d.pfViaStaticNetsPath(), d.pfViaNetsPath()} {
		assert.True(t, fileExists(p), "expected PF table file %s to exist", p)
	}
	viaStaticRaw, err := os.ReadFile(d.pfViaStaticNetsPath())
	require.NoError(t, err)
	assert.Equal(t, "1.1.1.1/32\n", string(viaStaticRaw))

	// disablePFLocked removes all table files and kills <direct_dynamic>.
	cmds = nil
	d.mu.Lock()
	d.disablePFLocked()
	d.mu.Unlock()

	assert.Contains(t, cmds, "pfctl -f /etc/pf.conf")
	assert.Contains(t, cmds, "pfctl -t direct_dynamic -T kill")
	assert.Contains(t, cmds, "pfctl -X 445566")
	for _, p := range []string{d.pfConfPath(), d.pfTokenPath(), d.pfDirectNetsPath(), d.pfViaStaticNetsPath(), d.pfViaNetsPath()} {
		assert.False(t, fileExists(p), "expected PF artifact %s to be removed on disable", p)
	}
}

func TestPF_KillPFStatesForPrefixes(t *testing.T) {
	t.Run("targeted kills for <= 128 matched IPv4 and IPv6 remote IPs", func(t *testing.T) {
		moved := new(bart.Lite)
		moved.Insert(netip.MustParsePrefix("198.51.100.0/24"))
		moved.Insert(netip.MustParsePrefix("2001:db8:cafe::/48"))

		statesOut := strings.Join([]string{
			"No ALTQ support in kernel",
			"ALTQ related functions disabled",
			"ALL tcp 192.168.0.10:50001 -> 198.51.100.20:443       ESTABLISHED:ESTABLISHED",
			"ALL udp 192.168.0.10:50002 -> 198.51.100.20:443       SINGLE:MULTIPLE", // duplicate IP
			"ALL tcp 192.168.0.10:50003 -> 93.184.216.34:443       ESTABLISHED:ESTABLISHED",
			"ALL tcp 2001:db8::1[51000] -> 2001:db8:cafe::42[443]       ESTABLISHED:ESTABLISHED",
			"ALL tcp 192.168.0.10:443 <- 198.51.100.7:52000       ESTABLISHED:ESTABLISHED",
		}, "\n") + "\n"

		var cmds []string
		err := killPFStatesForPrefixes(context.Background(), moved, func(_ context.Context, name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "states" {
				return statesOut, nil
			}
			return "", nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{
			"pfctl -s states",
			"pfctl -k 0.0.0.0/0 -k 198.51.100.7",
			"pfctl -k 0.0.0.0/0 -k 198.51.100.20",
			"pfctl -k ::/0 -k 2001:db8:cafe::42",
		}, cmds)
	})

	t.Run("falls back to pfctl -F states when more than 128 unique IPs match", func(t *testing.T) {
		moved := new(bart.Lite)
		moved.Insert(netip.MustParsePrefix("198.51.100.0/24"))

		var lines []string
		for i := 1; i <= 129; i++ {
			lines = append(lines, fmt.Sprintf("ALL tcp 192.168.0.10:%d -> 198.51.100.%d:443 ESTABLISHED:ESTABLISHED", 40000+i, i))
		}
		statesOut := strings.Join(lines, "\n") + "\n"

		var cmds []string
		err := killPFStatesForPrefixes(context.Background(), moved, func(_ context.Context, name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "states" {
				return statesOut, nil
			}
			return "", nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{
			"pfctl -s states",
			"pfctl -F states",
		}, cmds)
	})

	t.Run("falls back to pfctl -F states on parse error or pfctl -s error", func(t *testing.T) {
		moved := new(bart.Lite)
		moved.Insert(netip.MustParsePrefix("198.51.100.0/24"))

		var cmds []string
		err := killPFStatesForPrefixes(context.Background(), moved, func(_ context.Context, name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "states" {
				return "unparseable garbage line without arrow\n", nil
			}
			return "", nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"pfctl -s states", "pfctl -F states"}, cmds)

		cmds = nil
		err = killPFStatesForPrefixes(context.Background(), moved, func(_ context.Context, name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "states" {
				return "", errors.New("pfctl failed")
			}
			return "", nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"pfctl -s states", "pfctl -F states"}, cmds)
	})
}

func TestVpnPanel_DirectManageDNSValidationAndPinnedViaIPs(t *testing.T) {
	l := test.NewLogger()
	reg := routetable.NewRegistry(l)
	defer reg.Close()

	cidrPath := filepath.Join(t.TempDir(), "direct.txt")
	require.NoError(t, os.WriteFile(cidrPath, []byte("198.51.100.0/24\n"), 0o600))

	makePanel := func(exits []netip.Addr) (*vpnPanel, *exitClient) {
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultAction: "drop",
				DirectMode:    "userspace",
				Exits:         exits,
				RouteSets: []ExitRouteSetConfig{
					{Name: "ru-direct", Type: "cidr", Path: cidrPath, Action: "direct"},
				},
			},
			Logger:             l,
			RouteTableRegistry: reg,
			Probe: func(netip.Addr, time.Time) exitPeerHealth {
				return exitPeerHealth{Reachable: true, Direct: true, RTTMs: 10, HasTunnel: true}
			},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = ec.Close() })

		ctrl := &Control{
			f: &Interface{
				exitClient:    ec,
				myVpnAddrs:    []netip.Addr{netip.MustParseAddr("10.42.0.99")},
				myVpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")},
				l:             l,
			},
			l: l,
		}
		cfg := defaultVpnPanelConfig()
		cfg.Enabled = true
		cfg.Listen = "127.0.0.1:0"
		cfg.StateDir = t.TempDir()
		p, err := newVpnPanelFromConfig(context.Background(), l, nil, ctrl, cfg, newMockVpnOSDriver())
		require.NoError(t, err)
		return p, ec
	}

	t.Run("rejects ManageDNS when exits is empty under default_action direct", func(t *testing.T) {
		p, ec := makePanel(nil)
		direct := "direct"
		on := true
		_, err := p.ApplyUpdate(vpnPanelUpdateRequest{
			DefaultAction: &direct,
			ManageDNS:     &on,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "manage_dns")
		assert.Equal(t, "drop", ec.Snapshot(time.Now()).DefaultAction)
	})

	t.Run("populates SetPinnedViaIPs under direct+ManageDNS and clears on DisableVpn", func(t *testing.T) {
		exit1 := netip.MustParseAddr("10.42.0.10")
		p, ec := makePanel([]netip.Addr{exit1})

		direct := "direct"
		on := true
		dns := []string{"1.1.1.1", "8.8.8.8"}
		_, err := p.ApplyUpdate(vpnPanelUpdateRequest{
			DefaultAction: &direct,
			ManageDNS:     &on,
			DNSServers:    &dns,
		})
		require.NoError(t, err)

		ec.mu.Lock()
		pinned := append([]netip.Addr(nil), ec.pinnedViaIPs...)
		ec.mu.Unlock()
		assert.Equal(t, []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("8.8.8.8"),
		}, pinned)

		// Also verify policy places pinned DNS into <via_static_nets>.
		pol := p.buildOSRoutePolicy(ec, ec.Snapshot(time.Now()), true, true, []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("8.8.8.8"),
		})
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("1.1.1.1/32"),
			netip.MustParsePrefix("8.8.8.8/32"),
		}, pol.ViaStaticNets)
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("198.51.100.0/24"),
		}, pol.DirectNets)

		// DisableVpn clears pinnedViaIPs.
		_, err = p.DisableVpn(false)
		require.NoError(t, err)

		ec.mu.Lock()
		pinnedAfter := append([]netip.Addr(nil), ec.pinnedViaIPs...)
		ec.mu.Unlock()
		assert.Empty(t, pinnedAfter)
	})
}
