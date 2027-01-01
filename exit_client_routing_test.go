package nebula

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/routetable"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func writeTempCIDRFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestExitClient_SevenLayerDecisions(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")
	exitD := netip.MustParseAddr("10.42.0.13")
	pinnedV4 := netip.MustParseAddr("198.51.100.77")
	pinnedV6 := netip.MustParseAddr("2001:db8:99::77")

	cidrViaPath := writeTempCIDRFile(t, "via.txt", "198.51.100.0/24\n203.0.113.0/24\n")
	cidrDirectPath := writeTempCIDRFile(t, "direct.txt", "192.0.2.0/24\n")
	cidrDropPath := writeTempCIDRFile(t, "drop.txt", "198.18.0.0/16\n")

	reg := routetable.NewRegistry(test.NewLogger())
	defer reg.Close()

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "exit",
			Exits:         []netip.Addr{exitA, exitB},
			ExitGroups: map[string][]netip.Addr{
				"eu": {exitC, exitD},
			},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("198.51.100.128/25"), Direct: true},
				{CIDR: netip.MustParsePrefix("203.0.113.128/25"), Via: exitB},
			},
			RouteSets: []ExitRouteSetConfig{
				{Name: "rs-via", Type: "cidr", Path: cidrViaPath, Action: "via", ExitGroup: "eu"},
				{Name: "rs-direct", Type: "cidr", Path: cidrDirectPath, Action: "direct"},
				{Name: "rs-drop", Type: "cidr", Path: cidrDropPath, Action: "drop"},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			if ip == exitC {
				return exitPeerHealth{HasTunnel: true, Reachable: false}
			}
			return exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 10}
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	ec.SetPinnedViaIPs([]netip.Addr{pinnedV4, pinnedV6})
	ec.SetProbePortExit(59001, exitB)
	ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{
			Prefix: netip.MustParsePrefix("198.51.100.0/26"), // disjoint from pinnedV4 (.77) and static 198.51.100.128/25
			Route:  ExitSplitRoute{CIDR: netip.MustParsePrefix("198.51.100.0/26"), Via: exitB},
			TTL:    time.Minute,
		},
		{
			Prefix: netip.MustParsePrefix("198.51.100.192/26"), // shadowed by static 198.51.100.128/25
			Route:  ExitSplitRoute{CIDR: netip.MustParsePrefix("198.51.100.192/26"), Via: exitB},
			TTL:    time.Minute,
		},
	})

	// Populate healthSnap so Layer 5 picks healthy exitD instead of unhealthy exitC.
	ec.evaluateFailover(time.Now())

	ec.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 { return 1001 })
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{{UID: 1001, Exits: []netip.Addr{exitB}}}))

	cases := []struct {
		name        string
		pkt         *firewall.Packet
		wantExpDec  exitRouteDecision
		wantExpGW   netip.Addr
		wantDefDec  exitRouteDecision
		wantDefGW   netip.Addr
		wantLegacy  netip.Addr
		wantHandled bool
	}{
		{
			name:        "layer2 probe port overrides static direct and route set",
			pkt:         makeAppFlowPacket(iputil.IPProtocolUDP, 59001, 53, "198.51.100.130"),
			wantExpDec:  exitRoutePeer,
			wantExpGW:   exitB,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  exitB,
			wantHandled: true,
		},
		{
			name:        "layer3 static direct beats layer4 dynamic and layer5 route set",
			pkt:         makeAppFlowPacket(iputil.IPProtocolTCP, 40001, 443, "198.51.100.200"),
			wantExpDec:  exitRouteDirect,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  netip.Addr{},
			wantHandled: true,
		},
		{
			name:        "layer3 pinned v4 /32 via beats layer4 dynamic",
			pkt:         makeAppFlowPacket(iputil.IPProtocolTCP, 40002, 443, pinnedV4.String()),
			wantExpDec:  exitRoutePeer,
			wantExpGW:   pinnedV4,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  pinnedV4,
			wantHandled: true,
		},
		{
			name:        "layer3 pinned v6 /128 via",
			pkt:         makeAppFlowPacket(iputil.IPProtocolTCP, 40003, 443, pinnedV6.String()),
			wantExpDec:  exitRoutePeer,
			wantExpGW:   pinnedV6,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  pinnedV6,
			wantHandled: true,
		},
		{
			name:        "layer4 dynamic split route beats layer5 route set",
			pkt:         makeAppFlowPacket(iputil.IPProtocolTCP, 40004, 443, "198.51.100.10"),
			wantExpDec:  exitRoutePeer,
			wantExpGW:   exitB,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  exitB,
			wantHandled: true,
		},
		{
			name:        "layer5 route set via picks first healthy exit in group",
			pkt:         makeAppFlowPacket(iputil.IPProtocolTCP, 40005, 443, "203.0.113.10"),
			wantExpDec:  exitRoutePeer,
			wantExpGW:   exitD,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  exitD,
			wantHandled: true,
		},
		{
			name:        "layer5 route set direct",
			pkt:         makeAppFlowPacket(iputil.IPProtocolTCP, 40006, 443, "192.0.2.50"),
			wantExpDec:  exitRouteDirect,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  netip.Addr{},
			wantHandled: true,
		},
		{
			name:        "layer5 route set drop",
			pkt:         makeAppFlowPacket(iputil.IPProtocolTCP, 40007, 443, "198.18.1.5"),
			wantExpDec:  exitRouteDrop,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  netip.Addr{},
			wantHandled: true,
		},
		{
			name:        "no explicit match falls through to layer7 app rule",
			pkt:         makeAppFlowPacket(iputil.IPProtocolTCP, 40008, 443, "1.1.1.1"),
			wantExpDec:  exitRouteNoMatch,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitB,
			wantLegacy:  exitB,
			wantHandled: true,
		},
		{
			name:        "non-tcp/udp falls through to layer7 default exit",
			pkt:         makeAppFlowPacket(iputil.IPProtocolICMP, 0, 1, "1.1.1.1"),
			wantExpDec:  exitRouteNoMatch,
			wantDefDec:  exitRoutePeer,
			wantDefGW:   exitA,
			wantLegacy:  exitA,
			wantHandled: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expDec, expGW := ec.RouteExplicit(tc.pkt)
			assert.Equalf(t, tc.wantExpDec, expDec, "RouteExplicit decision for %s", tc.name)
			assert.Equalf(t, tc.wantExpGW, expGW, "RouteExplicit gw for %s", tc.name)

			defDec, defGW := ec.RouteDefault(tc.pkt)
			assert.Equalf(t, tc.wantDefDec, defDec, "RouteDefault decision for %s", tc.name)
			assert.Equalf(t, tc.wantDefGW, defGW, "RouteDefault gw for %s", tc.name)

			gw, handled := ec.RouteForPacket(tc.pkt)
			assert.Equalf(t, tc.wantHandled, handled, "RouteForPacket handled for %s", tc.name)
			assert.Equalf(t, tc.wantLegacy, gw, "RouteForPacket gw for %s", tc.name)
		})
	}

	// Verify Layer 5 fails closed to candidates[0] (exitC) when all candidates are unhealthy.
	ec2, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "direct",
			ExitGroups: map[string][]netip.Addr{
				"eu": {exitC, exitD},
			},
			RouteSets: []ExitRouteSetConfig{
				{Name: "rs-via", Type: "cidr", Path: cidrViaPath, Action: "via", ExitGroup: "eu"},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			return exitPeerHealth{HasTunnel: true, Reachable: false}
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec2.Close()) }()
	ec2.evaluateFailover(time.Now())
	dec, gw := ec2.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 40010, 443, "203.0.113.10"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitC, gw, "must fail closed to candidates[0], never fall through")
}

func TestExitClient_DefaultActionsAndNoMatchVsDrop(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")

	t.Run("legacy default_enabled false returns NoMatch", func(t *testing.T) {
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{DefaultEnabled: false},
			Logger: test.NewLogger(),
		})
		require.NoError(t, err)
		dec, gw := ec.RouteDefault(makeAppFlowPacket(iputil.IPProtocolTCP, 1000, 443, "1.1.1.1"))
		assert.Equal(t, exitRouteNoMatch, dec)
		assert.False(t, gw.IsValid())
		lgw, handled := ec.RouteFor(netip.MustParseAddr("1.1.1.1"))
		assert.False(t, handled)
		assert.False(t, lgw.IsValid())
	})

	t.Run("explicit default_action drop returns terminal Drop", func(t *testing.T) {
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{DefaultAction: "drop", DefaultActionExplicit: true},
			Logger: test.NewLogger(),
		})
		require.NoError(t, err)
		dec, gw := ec.RouteDefault(makeAppFlowPacket(iputil.IPProtocolTCP, 1000, 443, "1.1.1.1"))
		assert.Equal(t, exitRouteDrop, dec)
		assert.False(t, gw.IsValid())
		lgw, handled := ec.RouteFor(netip.MustParseAddr("1.1.1.1"))
		assert.True(t, handled)
		assert.False(t, lgw.IsValid())
	})

	t.Run("default_action exit without exits returns Drop", func(t *testing.T) {
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{DefaultAction: "exit", DefaultActionExplicit: true},
			Logger: test.NewLogger(),
		})
		require.NoError(t, err)
		dec, gw := ec.RouteDefault(makeAppFlowPacket(iputil.IPProtocolTCP, 1000, 443, "1.1.1.1"))
		assert.Equal(t, exitRouteDrop, dec)
		assert.False(t, gw.IsValid())
		_, ok := ec.ActiveExitForDNS()
		assert.False(t, ok)
	})

	t.Run("ActiveExitForDNS returns false under default_action direct and drop", func(t *testing.T) {
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultAction:         "direct",
				DefaultActionExplicit: true,
				Exits:                 []netip.Addr{exitA},
			},
			Logger: test.NewLogger(),
		})
		require.NoError(t, err)
		_, ok := ec.ActiveExitForDNS()
		assert.False(t, ok)

		dec, gw := ec.RouteDefault(makeAppFlowPacket(iputil.IPProtocolTCP, 1000, 443, "1.1.1.1"))
		assert.Equal(t, exitRouteDirect, dec)
		assert.False(t, gw.IsValid())

		dropAction := "drop"
		require.NoError(t, ec.Configure(ExitClientUpdate{DefaultAction: &dropAction}))
		_, ok = ec.ActiveExitForDNS()
		assert.False(t, ok)

		exitAction := "exit"
		require.NoError(t, ec.Configure(ExitClientUpdate{DefaultAction: &exitAction}))
		active, ok := ec.ActiveExitForDNS()
		assert.True(t, ok)
		assert.Equal(t, exitA, active)
	})
}

func TestExitClient_PendingSyncSuppressionAndReload(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	highDirectPath := writeTempCIDRFile(t, "high-direct.txt", "198.51.100.0/24\n")
	lowDirectPath := writeTempCIDRFile(t, "low-direct.txt", "203.0.113.0/24\n")
	viaAssetPath := writeTempCIDRFile(t, "via-asset.txt", "192.0.2.0/24\n")

	var mu sync.Mutex
	assets := map[string]string{}
	resolver := func(id string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		p, ok := assets[id]
		return p, ok
	}

	reg := routetable.NewRegistry(test.NewLogger())
	defer reg.Close()

	var onChangeCalls atomic.Int32
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction:         "direct",
			DefaultActionExplicit: true,
			Exits:                 []netip.Addr{exitA},
			RouteSets: []ExitRouteSetConfig{
				{Name: "high-direct", Type: "cidr", Path: highDirectPath, Action: "direct"},
				{Name: "opt-unloaded", Type: "cidr", Asset: "missing-opt", Action: "via", Via: []netip.Addr{exitA}, Optional: true},
				{Name: "blocking-via", Type: "cidr", Asset: "blocked-via", Action: "via", Via: []netip.Addr{exitA}},
				{Name: "low-direct", Type: "cidr", Path: lowDirectPath, Action: "direct"},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		RouteSetResolver:   resolver,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()
	ec.SetOnChange(func() { onChangeCalls.Add(1) })

	// Higher-priority direct ABOVE the unloaded via set still resolves Direct.
	dec, _ := ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 1001, 443, "198.51.100.5"))
	assert.Equal(t, exitRouteDirect, dec)

	// Lower-priority direct BELOW the unloaded non-optional via set is suppressed -> Drop.
	dec, _ = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 1002, 443, "203.0.113.5"))
	assert.Equal(t, exitRouteDrop, dec)

	// default_action: direct is also suppressed -> Drop.
	dec, _ = ec.RouteDefault(makeAppFlowPacket(iputil.IPProtocolTCP, 1003, 443, "8.8.8.8"))
	assert.Equal(t, exitRouteDrop, dec)

	now := time.Now()
	snap := ec.Snapshot(now)
	assert.True(t, snap.PendingSync)
	assert.True(t, snap.DirectSuppressed)
	assert.Equal(t, []string{"blocking-via"}, snap.BlockingRouteSets)

	st := ec.Status(now)
	require.NotNil(t, st)
	raw, err := json.Marshal(st)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"pending_sync":true`)
	assert.Contains(t, string(raw), `"direct_suppressed":true`)
	assert.Contains(t, string(raw), `"blocking_route_sets":["blocking-via"]`)

	// Resolve blocking-via asset and call ReloadRouteSets().
	genBefore := snap.Gen
	mu.Lock()
	assets["blocked-via"] = viaAssetPath
	mu.Unlock()
	ec.ReloadRouteSets()

	snapAfter := ec.Snapshot(now)
	assert.False(t, snapAfter.PendingSync)
	assert.False(t, snapAfter.DirectSuppressed)
	assert.Empty(t, snapAfter.BlockingRouteSets)
	assert.Greater(t, snapAfter.Gen, genBefore)
	assert.Equal(t, int32(1), onChangeCalls.Load())

	dec, gw := ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 1004, 443, "192.0.2.10"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitA, gw)

	dec, _ = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 1002, 443, "203.0.113.5"))
	assert.Equal(t, exitRouteDirect, dec)

	dec, _ = ec.RouteDefault(makeAppFlowPacket(iputil.IPProtocolTCP, 1003, 443, "8.8.8.8"))
	assert.Equal(t, exitRouteDirect, dec)

	// Optional-only unloaded set does NOT trigger pending_sync.
	require.NoError(t, ec.Configure(ExitClientUpdate{
		RouteSets: &[]ExitRouteSetConfig{
			{Name: "opt-unloaded", Type: "cidr", Asset: "missing-opt", Action: "via", Via: []netip.Addr{exitA}, Optional: true},
		},
	}))
	snapOpt := ec.Snapshot(now)
	assert.False(t, snapOpt.PendingSync)
	assert.False(t, snapOpt.DirectSuppressed)
	assert.Empty(t, snapOpt.BlockingRouteSets)
	dec, _ = ec.RouteDefault(makeAppFlowPacket(iputil.IPProtocolTCP, 1003, 443, "8.8.8.8"))
	assert.Equal(t, exitRouteDirect, dec)
}

func TestExitClient_ExitGroupsRecompileEmptyFailClosedAndOnSwap(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	listPath := writeTempCIDRFile(t, "group-list.txt", "198.51.100.0/24\n")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := routetable.NewRegistry(test.NewLogger())
	reg.Start(ctx)
	defer reg.Close()

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "direct",
			ExitGroups: map[string][]netip.Addr{
				"eu": {exitA},
			},
			RouteSets: []ExitRouteSetConfig{
				{
					Name:          "eu-set",
					Type:          "cidr",
					Path:          listPath,
					Action:        "via",
					ExitGroup:     "eu",
					WatchInterval: 20 * time.Millisecond,
				},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	var swapCount atomic.Int32
	swapCh := make(chan struct{}, 4)
	ec.SetOnChange(func() {
		swapCount.Add(1)
		select {
		case swapCh <- struct{}{}:
		default:
		}
	})

	dec, gw := ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 2001, 443, "198.51.100.5"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitA, gw)

	// Update ExitGroups WITHOUT passing RouteSets -> cachedRouteSets must recompile.
	require.NoError(t, ec.Configure(ExitClientUpdate{
		ExitGroups: &map[string][]netip.Addr{"eu": {exitB}},
	}))
	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 2001, 443, "198.51.100.5"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitB, gw)

	// Update ExitGroups to empty slice [] -> empty candidates must fail closed to exitRouteDrop.
	require.NoError(t, ec.Configure(ExitClientUpdate{
		ExitGroups: &map[string][]netip.Addr{"eu": {}},
	}))
	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 2001, 443, "198.51.100.5"))
	assert.Equal(t, exitRouteDrop, dec)
	assert.False(t, gw.IsValid())

	// Restore exitA, drain earlier Configure notifications, then overwrite CIDR file
	// on disk and verify WatchInterval OnSwap bumps Gen & fires SetOnChange.
	require.NoError(t, ec.Configure(ExitClientUpdate{
		ExitGroups: &map[string][]netip.Addr{"eu": {exitA}},
	}))
	for {
		select {
		case <-swapCh:
		default:
			goto drained
		}
	}
drained:
	genBeforeSwap := ec.Snapshot(time.Now()).Gen
	changesBeforeSwap := swapCount.Load()

	// Ensure modtime/size advances reliably on macOS filesystems.
	time.Sleep(25 * time.Millisecond)
	require.NoError(t, os.WriteFile(listPath, []byte("198.51.100.0/24\n203.0.113.0/24\n"), 0o600))

	select {
	case <-swapCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for routetable OnSwap callback")
	}

	assert.Greater(t, ec.Snapshot(time.Now()).Gen, genBeforeSwap)
	assert.Greater(t, swapCount.Load(), changesBeforeSwap)
	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 2002, 443, "203.0.113.9"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitA, gw)
}

func TestExitClient_AppRulesSurviveConfigureAndCollectVPNIPs(t *testing.T) {
	staticExit := netip.MustParseAddr("10.42.0.10")
	removedStaticExit := netip.MustParseAddr("10.42.0.11")
	groupExit := netip.MustParseAddr("10.42.0.12")
	discoveredExit := netip.MustParseAddr("10.42.0.20")
	routeSetExit := netip.MustParseAddr("10.42.0.30")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "exit",
			Exits:         []netip.Addr{staticExit, removedStaticExit},
			ExitGroups:    map[string][]netip.Addr{"eu": {groupExit}},
			RouteSets: []ExitRouteSetConfig{
				{Name: "rs", Type: "cidr", Asset: "missing", Action: "via", Via: []netip.Addr{routeSetExit}, Optional: true},
			},
		},
		Logger: test.NewLogger(),
		MapNodes: func(time.Time) []exitNatMapNode {
			return []exitNatMapNode{{VPNAddr: discoveredExit, Name: "disc"}}
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{discoveredExit, removedStaticExit}},
		{UID: 1002, Exits: []netip.Addr{removedStaticExit}},
	}))

	// SetAppExitRules must NOT mutate cfg.Exits.
	snap := ec.Snapshot(time.Now())
	assert.Equal(t, []netip.Addr{staticExit, removedStaticExit}, snap.Exits)

	// collectExitNodeVPNIPs & AllExitVPNIPs include exits, exit_groups, route_sets, and app extraExits.
	pfIPs := collectExitNodeVPNIPs(snap)
	assert.ElementsMatch(t, []netip.Addr{staticExit, removedStaticExit, groupExit, discoveredExit, routeSetExit}, pfIPs)
	assert.ElementsMatch(t, []netip.Addr{staticExit, removedStaticExit, groupExit, discoveredExit, routeSetExit}, ec.AllExitVPNIPs())

	// Configure removes removedStaticExit: UID 1002 is pruned away, UID 1001 keeps discoveredExit!
	require.NoError(t, ec.Configure(ExitClientUpdate{
		Exits: &[]netip.Addr{staticExit},
	}))
	assert.Equal(t, []AppExitRule{
		{UID: 1001, Exits: []netip.Addr{discoveredExit}},
	}, ec.AppExitRules())
}

func TestExitClient_RouteExplain(t *testing.T) {
	selfIP := netip.MustParseAddr("10.42.0.1")
	meshIP := netip.MustParseAddr("10.42.0.5")
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	unsafeGW := netip.MustParseAddr("10.42.0.15")

	listPath := writeTempCIDRFile(t, "explain.txt", "192.0.2.0/24\n")
	reg := routetable.NewRegistry(test.NewLogger())
	defer reg.Close()

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "exit",
			Exits:         []netip.Addr{exitA},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Direct: true},
			},
			RouteSets: []ExitRouteSetConfig{
				{Name: "rs-via", Type: "cidr", Path: listPath, Action: "via", Via: []netip.Addr{exitB}},
				{Name: "unloaded-blocking", Type: "cidr", Asset: "pending", Action: "drop"},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		IsSelf:             func(ip netip.Addr) bool { return ip == selfIP },
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{
			Prefix: netip.MustParsePrefix("203.0.113.0/24"),
			Route:  ExitSplitRoute{CIDR: netip.MustParsePrefix("203.0.113.0/24"), Via: exitB},
			TTL:    time.Minute,
		},
	})

	selfFn := func(ip netip.Addr) bool { return ip == selfIP }
	meshFn := func(ip netip.Addr) bool { return ip == meshIP }
	unsafeFn := func(ip netip.Addr) []netip.Addr {
		if netip.MustParsePrefix("172.16.0.0/16").Contains(ip) {
			return []netip.Addr{unsafeGW}
		}
		return nil
	}

	cases := []struct {
		name      string
		ip        netip.Addr
		wantLayer string
		wantDec   string
		wantGW    netip.Addr
	}{
		{name: "layer1 self", ip: selfIP, wantLayer: "layer1:self", wantDec: "direct"},
		{name: "layer1 mesh", ip: meshIP, wantLayer: "layer1:mesh", wantDec: "peer", wantGW: meshIP},
		{name: "layer3 static split", ip: netip.MustParseAddr("198.51.100.5"), wantLayer: "layer3:static_split", wantDec: "direct"},
		{name: "layer4 dynamic split", ip: netip.MustParseAddr("203.0.113.5"), wantLayer: "layer4:dynamic_split", wantDec: "peer", wantGW: exitB},
		{name: "layer5 route set", ip: netip.MustParseAddr("192.0.2.5"), wantLayer: "layer5:route_set", wantDec: "peer", wantGW: exitB},
		{name: "layer6 unsafe_routes", ip: netip.MustParseAddr("172.16.5.5"), wantLayer: "layer6:unsafe_routes", wantDec: "peer", wantGW: unsafeGW},
		{name: "layer7 default", ip: netip.MustParseAddr("1.1.1.1"), wantLayer: "layer7:default", wantDec: "peer", wantGW: exitA},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := ec.RouteExplain(tc.ip, selfFn, meshFn, unsafeFn)
			assert.Equalf(t, tc.wantLayer, res.Layer, "RouteExplain layer for %s", tc.name)
			assert.Equalf(t, tc.wantDec, res.Decision, "RouteExplain decision for %s", tc.name)
			assert.Equalf(t, tc.wantGW, res.Target, "RouteExplain target for %s", tc.name)
			assert.True(t, res.PendingSync)
			assert.Equal(t, []string{"layer2:probe_port_overrides", "layer7:app_uid_rules"}, res.SkippedLayers)
		})
	}
}

func TestExitClient_OnRouteChangeReentrantReloadAndConfigure(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	listPath := writeTempCIDRFile(t, "reentrant.cidr", "198.51.100.0/24\n")
	exitA := netip.MustParseAddr("10.100.0.10")
	exitB := netip.MustParseAddr("10.100.0.11")

	reg := routetable.NewRegistry(nil)
	defer reg.Close()

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "exit",
			Exits:         []netip.Addr{exitA, exitB},
			RouteSets: []ExitRouteSetConfig{
				{
					Name:   "rs",
					Type:   "cidr",
					Path:   listPath,
					Action: "direct",
				},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	var stage atomic.Int32
	var cfgErr atomic.Value
	ec.SetOnChange(func() {
		switch stage.Add(1) {
		case 1:
			// Triggered from ec.Configure(); re-enter ec.ReloadRouteSets() synchronously.
			ec.ReloadRouteSets()
		case 2:
			// Triggered from the re-entrant ec.ReloadRouteSets(); re-enter ec.Configure() synchronously.
			if err := ec.Configure(ExitClientUpdate{ActiveExit: &exitB}); err != nil {
				cfgErr.Store(err.Error())
			}
		}
	})

	done := make(chan error, 1)
	go func() {
		done <- ec.Configure(ExitClientUpdate{
			Exits: &[]netip.Addr{exitA, exitB},
		})
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out: onRouteChange re-entering ReloadRouteSets/Configure deadlocked")
	}

	assert.Nil(t, cfgErr.Load())
	assert.Equal(t, int32(3), stage.Load())
	assert.Equal(t, exitB, ec.Snapshot(time.Now()).ActiveExit)
}

func TestExitClient_BlockedExitsRouteSetsGroupsAndSplitRoutesException(t *testing.T) {
	exitA := netip.MustParseAddr("10.100.0.10")
	exitB := netip.MustParseAddr("10.100.0.11")
	exitC := netip.MustParseAddr("10.100.0.12")
	groupPath := writeTempCIDRFile(t, "blocked-group.cidr", "198.51.100.0/24\n")
	viaPath := writeTempCIDRFile(t, "blocked-via.cidr", "203.0.113.0/24\n")

	reg := routetable.NewRegistry(nil)
	defer reg.Close()

	var warmMu sync.Mutex
	warmed := make(map[netip.Addr]int)

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction:         "direct",
			DefaultActionExplicit: true,
			Exits:                 []netip.Addr{exitA, exitB},
			BlockedExits:          []netip.Addr{exitA},
			StandbyWarmupInterval: 10 * time.Second,
			ExitGroups: map[string][]netip.Addr{
				"eu": {exitA, exitB},
			},
			SplitRoutes: []ExitSplitRoute{
				// Explicit split_routes MUST still route via exitA even though exitA is blocked!
				{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Via: exitA},
			},
			RouteSets: []ExitRouteSetConfig{
				{Name: "rs-group", Type: "cidr", Path: groupPath, Action: "via", ExitGroup: "eu"},
				{Name: "rs-via", Type: "cidr", Path: viaPath, Action: "via", Via: []netip.Addr{exitA, exitC}},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		WarmPeer: func(ip netip.Addr) {
			warmMu.Lock()
			warmed[ip]++
			warmMu.Unlock()
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	// RouteExplicit & RouteExplain skip blocked exitA in group and via route_sets, picking exitB and exitC.
	dec, gw := ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 10001, 443, "198.51.100.10"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitB, gw)
	res := ec.RouteExplain(netip.MustParseAddr("198.51.100.10"), nil, nil, nil)
	assert.Equal(t, "peer", res.Decision)
	assert.Equal(t, exitB, res.Target)

	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 10002, 443, "203.0.113.10"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitC, gw)

	// Explicit split_routes via blocked exitA MUST remain intact.
	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 10003, 443, "192.0.2.10"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitA, gw)

	// Locally blocking exitB too leaves rs-group with zero candidates -> fail closed to exitRouteDrop.
	_, err = ec.BlockExit(exitB)
	require.NoError(t, err)
	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 10004, 443, "198.51.100.10"))
	assert.Equal(t, exitRouteDrop, dec)
	assert.False(t, gw.IsValid())
	res = ec.RouteExplain(netip.MustParseAddr("198.51.100.10"), nil, nil, nil)
	assert.Equal(t, "drop", res.Decision)

	// Warmup targets exclude blocked exits from route_sets & exit_groups (exitB is blocked, exitC is unblocked).
	ec.warmStandbyExits()
	warmMu.Lock()
	assert.Zero(t, warmed[exitB])
	assert.GreaterOrEqual(t, warmed[exitC], 1)
	warmMu.Unlock()

	// Unblocking exitB restores exitB in rs-group immediately.
	_, err = ec.UnblockExit(exitB)
	require.NoError(t, err)
	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 10005, 443, "198.51.100.10"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitB, gw)
}

func TestExitClient_BlockedExitsDynamicAppAndAllExitVPNIPs(t *testing.T) {
	exitA := netip.MustParseAddr("10.100.0.10")
	exitB := netip.MustParseAddr("10.100.0.11")
	exitC := netip.MustParseAddr("10.100.0.12")
	now := time.Unix(1_700_090_000, 0)

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction:         "direct",
			DefaultActionExplicit: true,
			Exits:                 []netip.Addr{exitA, exitB, exitC},
			BlockedExits:          []netip.Addr{exitA},
			SplitRoutes: []ExitSplitRoute{
				// Explicit split_routes via blocked exitA MUST remain intact and in AllExitVPNIPs/hasExitPeer.
				{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Via: exitA},
			},
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { return now },
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	ec.SetConnectionUIDResolver(func(_ uint8, _ netip.Addr, _ uint16, _ netip.Addr, _ uint16) int32 {
		return 1001
	})
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitB, exitC}},
	}))

	// Upserting a dynamic route via already-blocked exitA is rejected; exitB succeeds.
	assert.Equal(t, 0, ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{
			Prefix: netip.MustParsePrefix("203.0.113.10/32"),
			Route:  ExitSplitRoute{Via: exitA},
			TTL:    time.Minute,
			Domain: "blocked.example",
		},
	}))
	assert.Equal(t, 1, ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{
			Prefix: netip.MustParsePrefix("203.0.113.20/32"),
			Route:  ExitSplitRoute{Via: exitB},
			TTL:    time.Minute,
			Domain: "dyn.example",
		},
	}))

	// Before blocking exitB: dynamic route, app rule (populates flow cache), hasExitPeer, AllExitVPNIPs all use exitB.
	dec, gw := ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 11001, 443, "203.0.113.20"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitB, gw)
	assert.Equal(t, exitB, ec.RouteExplain(netip.MustParseAddr("203.0.113.20"), nil, nil, nil).Target)

	appPkt := makeAppFlowPacket(iputil.IPProtocolTCP, 11002, 443, "198.51.100.50")
	dec, gw = ec.RouteDefault(appPkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitB, gw)
	assert.True(t, ec.hasExitPeer(exitB))
	assert.ElementsMatch(t, []netip.Addr{exitA, exitB, exitC}, ec.AllExitVPNIPs())

	// knownExitIPsLocked excludes blocked exitA unless present in static split_routes.
	ec.mu.Lock()
	known := ec.knownExitIPsLocked()
	ec.mu.Unlock()
	assert.Contains(t, known, exitB)
	assert.Contains(t, known, exitC)

	// Block exitB -> dynamic route skips exitB, cached app flow immediately switches to exitC,
	// hasExitPeer(exitB) is false, AllExitVPNIPs excludes exitB, knownExitIPsLocked excludes exitB.
	_, err = ec.BlockExit(exitB)
	require.NoError(t, err)

	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 11003, 443, "203.0.113.20"))
	assert.Equal(t, exitRouteNoMatch, dec)
	assert.False(t, gw.IsValid())
	explain := ec.RouteExplain(netip.MustParseAddr("203.0.113.20"), nil, nil, nil)
	assert.Equal(t, "direct", explain.Decision)
	assert.NotEqual(t, "layer4:dynamic_split", explain.Layer)

	dec, gw = ec.RouteDefault(appPkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitC, gw)

	assert.False(t, ec.hasExitPeer(exitB))
	assert.ElementsMatch(t, []netip.Addr{exitA, exitC}, ec.AllExitVPNIPs())
	ec.mu.Lock()
	known = ec.knownExitIPsLocked()
	ec.mu.Unlock()
	assert.NotContains(t, known, exitB)

	// Block exitC as well -> app rule has zero unblocked exits and fails closed with exitRouteDrop.
	_, err = ec.BlockExit(exitC)
	require.NoError(t, err)
	dec, gw = ec.RouteDefault(appPkt)
	assert.Equal(t, exitRouteDrop, dec)
	assert.False(t, gw.IsValid())
	assert.False(t, ec.hasExitPeer(exitC))
	assert.Equal(t, []netip.Addr{exitA}, ec.AllExitVPNIPs())

	// Explicit static split_routes via blocked exitA stays intact.
	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 11004, 443, "192.0.2.10"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitA, gw)
	assert.True(t, ec.hasExitPeer(exitA))

	// Unblocking exitB restores both the dynamic route and the app rule.
	_, err = ec.UnblockExit(exitB)
	require.NoError(t, err)
	dec, gw = ec.RouteExplicit(makeAppFlowPacket(iputil.IPProtocolTCP, 11005, 443, "203.0.113.20"))
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitB, gw)
	dec, gw = ec.RouteDefault(appPkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitB, gw)
	assert.True(t, ec.hasExitPeer(exitB))
}

func TestExitClient_ConcurrentSelectActiveExitDuringConfigureCompile(t *testing.T) {
	exitA := netip.MustParseAddr("10.100.0.10")
	exitDisc := netip.MustParseAddr("10.100.0.20")
	listPath := writeTempCIDRFile(t, "concurrent-compile.cidr", "198.51.100.0/24\n")

	reg := routetable.NewRegistry(nil)
	defer reg.Close()

	enteredResolver := make(chan struct{})
	releaseResolver := make(chan struct{})

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "exit",
			Exits:         []netip.Addr{exitA},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		RouteSetResolver: func(assetID string) (string, bool) {
			if assetID == "slow-asset" {
				close(enteredResolver)
				<-releaseResolver
				return listPath, true
			}
			return "", false
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	done := make(chan error, 1)
	go func() {
		done <- ec.Configure(ExitClientUpdate{
			RouteSets: &[]ExitRouteSetConfig{
				{Name: "rs-slow", Type: "cidr", Asset: "slow-asset", Action: "direct"},
			},
		})
	}()

	<-enteredResolver
	require.NoError(t, ec.SelectActiveExit(exitDisc))
	close(releaseResolver)

	require.NoError(t, <-done)
	snap := ec.Snapshot(time.Now())
	assert.Equal(t, exitDisc, snap.ActiveExit)
	assert.Equal(t, exitDisc.String(), snap.ManualExit)
}
