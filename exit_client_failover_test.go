package nebula

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/overlaytest"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routetable"
	"github.com/slackhq/nebula/routing"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestExitClient_ColdDeadCandidateChainedFailoverAndOnDemandWarmup(t *testing.T) {
	eu1 := netip.MustParseAddr("10.42.0.10")
	eu2 := netip.MustParseAddr("10.42.0.11")
	eu3 := netip.MustParseAddr("10.42.0.12")
	listPath := writeTempCIDRFile(t, "eu-cold.txt", "198.51.100.0/24\n")

	reg := routetable.NewRegistry(test.NewLogger())
	defer reg.Close()

	var mu sync.Mutex
	t0 := time.Unix(1_700_050_000, 0)
	now := t0
	health := map[netip.Addr]exitPeerHealth{
		eu1: {HasTunnel: false, HasPendingHandshake: true},
		eu2: {HasTunnel: false},
		eu3: {HasTunnel: false},
	}
	var warmed []netip.Addr

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction:         "direct",
			DefaultActionExplicit: true,
			FailoverInterval:      3 * time.Second,
			FailoverThreshold:     3,
			StandbyWarmupInterval: 0, // periodic warmup disabled
			ExitGroups: map[string][]netip.Addr{
				"eu": {eu1, eu2, eu3},
			},
			RouteSets: []ExitRouteSetConfig{
				{Name: "eu-set", Type: "cidr", Path: listPath, Action: "via", ExitGroup: "eu"},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			mu.Lock()
			defer mu.Unlock()
			return health[ip]
		},
		WarmPeer: func(ip netip.Addr) {
			mu.Lock()
			warmed = append(warmed, ip)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	// monitorSchedule must be active even though default_action is direct (defaultEnabled=false).
	interval, warmup, active := ec.monitorSchedule()
	assert.True(t, active)
	assert.Equal(t, 3*time.Second, interval)
	assert.Zero(t, warmup)

	pkt := makeAppFlowPacket(iputil.IPProtocolTCP, 41000, 443, "198.51.100.55")

	// t0: eu1 has a pending handshake (attempted), still within cold grace -> eu1 selected, no on-demand warmup yet.
	ec.evaluateFailover(t0)
	dec, gw := ec.RouteExplicit(pkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, eu1, gw)
	mu.Lock()
	assert.Empty(t, warmed)
	mu.Unlock()

	// t0+14s: still below coldGrace (15s) -> stays on eu1.
	ec.evaluateFailover(t0.Add(14 * time.Second))
	dec, gw = ec.RouteExplicit(pkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, eu1, gw)

	// t0+15s: eu1 cold grace expires -> eu1 marked ColdUnhealthy, RouteExplicit switches to eu2,
	// AND on-demand warmup fires for cold unattempted eu2 and starts eu2's coldSince timer!
	ec.evaluateFailover(t0.Add(15 * time.Second))
	dec, gw = ec.RouteExplicit(pkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, eu2, gw)
	mu.Lock()
	assert.Equal(t, []netip.Addr{eu2}, warmed)
	mu.Unlock()

	// t0+29s: eu2 still in its 15s cold grace -> stays on eu2, eu3 not warmed yet.
	ec.evaluateFailover(t0.Add(29 * time.Second))
	dec, gw = ec.RouteExplicit(pkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, eu2, gw)
	mu.Lock()
	assert.Equal(t, []netip.Addr{eu2}, warmed)
	mu.Unlock()

	// t0+30s: eu2 is also cold-dead -> eu2 marked ColdUnhealthy, RouteExplicit chains to eu3,
	// AND on-demand warmup fires for eu3!
	ec.evaluateFailover(t0.Add(30 * time.Second))
	dec, gw = ec.RouteExplicit(pkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, eu3, gw)
	mu.Lock()
	assert.Equal(t, []netip.Addr{eu2, eu3}, warmed)
	mu.Unlock()

	// AvailableExits includes exit_group/route_set exits and reflects cold-dead unhealthy status.
	snap := ec.Snapshot(t0.Add(30 * time.Second))
	byIP := make(map[netip.Addr]ExitNodeView, len(snap.AvailableExits))
	for _, v := range snap.AvailableExits {
		byIP[v.VPNIP] = v
	}
	require.Contains(t, byIP, eu1)
	require.Contains(t, byIP, eu2)
	require.Contains(t, byIP, eu3)
	assert.False(t, byIP[eu1].Healthy)
	assert.False(t, byIP[eu2].Healthy)
	assert.True(t, byIP[eu3].Healthy)

	// Once eu1 establishes a tunnel again, it clears ColdUnhealthy and recovers cleanly.
	mu.Lock()
	health[eu1] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 12}
	mu.Unlock()
	ec.evaluateFailover(t0.Add(33 * time.Second))
	dec, gw = ec.RouteExplicit(pkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, eu1, gw)
}

func TestExitClient_ImmediateWarmupUncappedAboveThreeAndIncludesFirstCandidate(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	exits := make([]netip.Addr, 6)
	for i := range exits {
		exits[i] = netip.MustParseAddr(fmt.Sprintf("10.42.0.%d", 20+i))
	}
	listPath := writeTempCIDRFile(t, "warmup-many.txt", "203.0.113.0/24\n")

	reg := routetable.NewRegistry(test.NewLogger())
	defer reg.Close()

	var warmMu sync.Mutex
	warmedSet := make(map[netip.Addr]int)
	warmCh := make(chan netip.Addr, 64)

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction:         "direct",
			DefaultActionExplicit: true,
			FailoverInterval:      time.Hour,
			StandbyWarmupInterval: time.Hour,
			StandbyWarmupCount:    1, // global cap must NOT cap route_set warmup at 1 or 3
			ExitGroups: map[string][]netip.Addr{
				"eu": exits,
			},
			RouteSets: []ExitRouteSetConfig{
				{Name: "eu-many", Type: "cidr", Path: listPath, Action: "via", ExitGroup: "eu"},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		WarmPeer: func(ip netip.Addr) {
			warmMu.Lock()
			warmedSet[ip]++
			warmMu.Unlock()
			select {
			case warmCh <- ip:
			default:
			}
		},
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ec.Start(ctx)
	defer func() { require.NoError(t, ec.Close()) }()

	// Startup immediate warmup must warm ALL 6 candidates including candidates[0] without waiting 1h.
	warmedCount := func() int {
		warmMu.Lock()
		defer warmMu.Unlock()
		return len(warmedSet)
	}
	deadline := time.After(2 * time.Second)
	for warmedCount() < len(exits) {
		select {
		case <-warmCh:
		case <-deadline:
			t.Fatalf("timed out waiting for immediate startup warmup of all %d route_set peers (got %d)", len(exits), warmedCount())
		}
	}
	warmMu.Lock()
	for _, ip := range exits {
		assert.GreaterOrEqualf(t, warmedSet[ip], 1, "startup warmup must include candidate %s", ip)
	}
	clear(warmedSet)
	warmMu.Unlock()

	// ReloadRouteSets must also trigger immediate warmup of all 6 peers including candidates[0].
	ec.ReloadRouteSets()
	warmMu.Lock()
	for _, ip := range exits {
		assert.GreaterOrEqualf(t, warmedSet[ip], 1, "ReloadRouteSets warmup must include candidate %s", ip)
	}
	warmMu.Unlock()
}

func TestExitClient_SwitchActiveBumpsGenAndFiresOnChangeAndDirectRefreshPreservesRouteSets(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	rsExit1 := netip.MustParseAddr("10.42.0.30")
	rsExit2 := netip.MustParseAddr("10.42.0.31")
	appExit := netip.MustParseAddr("10.42.0.40")
	pinnedIP := netip.MustParseAddr("198.51.100.9")

	listPath := writeTempCIDRFile(t, "preserve-rs.txt", "192.0.2.0/24\n")
	reg := routetable.NewRegistry(test.NewLogger())
	defer reg.Close()

	t0 := time.Unix(1_700_060_000, 0)
	var mu sync.Mutex
	health := map[netip.Addr]exitPeerHealth{
		exitA:   {HasTunnel: true, Reachable: false},
		exitB:   {HasTunnel: true, Reachable: true, RTTMs: 10},
		rsExit1: {HasTunnel: true, Reachable: false},
		rsExit2: {HasTunnel: true, Reachable: true, RTTMs: 15},
		appExit: {HasTunnel: true, Reachable: true, RTTMs: 18},
	}

	var onRouteChanges atomic.Int32
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction:         "exit",
			DefaultActionExplicit: true,
			Exits:                 []netip.Addr{exitA, exitB},
			AutoFailover:          true,
			FailoverInterval:      2 * time.Second,
			FailoverThreshold:     1,
			ExitGroups: map[string][]netip.Addr{
				"rs": {rsExit1, rsExit2},
			},
			RouteSets: []ExitRouteSetConfig{
				{Name: "rs-via", Type: "cidr", Path: listPath, Action: "via", ExitGroup: "rs"},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		Now:                func() time.Time { return t0 },
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			mu.Lock()
			defer mu.Unlock()
			return health[ip]
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	ec.SetPinnedViaIPs([]netip.Addr{pinnedIP})
	ec.SetOnChange(func() {
		// Must be invoked outside ec.mu and ec.probeMu: verify calling Snapshot does not deadlock.
		_ = ec.Snapshot(t0)
		onRouteChanges.Add(1)
	})

	genBefore := ec.Snapshot(t0).Gen
	ec.evaluateFailover(t0)
	snapAfter := ec.Snapshot(t0)
	assert.Equal(t, exitB, snapAfter.ActiveExit)
	assert.Greater(t, snapAfter.Gen, genBefore, "switchActiveLocked must increment Gen")
	assert.Equal(t, int32(1), onRouteChanges.Load(), "switchActiveLocked failover must fire SetOnChange outside locks")

	// Switch to default_action: direct and call SetAppExitRules: refreshAppHealthSnapshot must
	// refresh appExit WITHOUT clobbering rsExit1/rsExit2 health entries in ec.healthSnap.
	directAct := "direct"
	require.NoError(t, ec.Configure(ExitClientUpdate{
		DefaultAction: &directAct,
		Exits:         &[]netip.Addr{exitA, exitB, appExit},
	}))
	ec.evaluateFailover(t0.Add(2 * time.Second))
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{{UID: 2001, Exits: []netip.Addr{appExit}}}))

	hs := ec.healthSnap.Load()
	require.NotNil(t, hs)
	assert.False(t, hs.peers[rsExit1].isHealthy(), "refreshAppHealthSnapshot must preserve route_set unhealthy state")
	assert.True(t, hs.peers[rsExit2].isHealthy())
	assert.True(t, hs.peers[appExit].isHealthy())

	// AvailableExits and knownExitIPsLocked include exits, exit_groups, route_sets, pinnedViaIPs, and appExits.
	avail := ec.Snapshot(t0.Add(2 * time.Second)).AvailableExits
	availIPs := make([]netip.Addr, 0, len(avail))
	for _, v := range avail {
		availIPs = append(availIPs, v.VPNIP)
	}
	assert.Contains(t, availIPs, exitA)
	assert.Contains(t, availIPs, rsExit1)
	assert.Contains(t, availIPs, rsExit2)
	assert.Contains(t, availIPs, pinnedIP)
	assert.Contains(t, availIPs, appExit)
}

func TestExitClient_NotifyRebindAndProbeMuHierarchyRace(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	eu1 := netip.MustParseAddr("10.42.0.10")
	eu2 := netip.MustParseAddr("10.42.0.11")
	eu3 := netip.MustParseAddr("10.42.0.12")
	listPath := writeTempCIDRFile(t, "rebind-race.txt", "198.51.100.0/24\n")

	reg := routetable.NewRegistry(test.NewLogger())
	defer reg.Close()

	var clockMu sync.Mutex
	now := time.Unix(1_700_070_000, 0)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceNow := func(d time.Duration) time.Time {
		clockMu.Lock()
		now = now.Add(d)
		tNow := now
		clockMu.Unlock()
		return tNow
	}

	var ecRef atomic.Pointer[exitClient]
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction:         "direct",
			DefaultActionExplicit: true,
			FailoverInterval:      5 * time.Millisecond,
			FailoverThreshold:     2,
			StandbyWarmupInterval: 10 * time.Millisecond,
			ExitGroups: map[string][]netip.Addr{
				"eu": {eu1, eu2, eu3},
			},
			RouteSets: []ExitRouteSetConfig{
				{Name: "eu-race", Type: "cidr", Path: listPath, Action: "via", ExitGroup: "eu"},
			},
		},
		Logger:             test.NewLogger(),
		RouteTableRegistry: reg,
		RebindGrace:        8 * time.Second,
		Now:                getNow,
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			// Intentionally acquire ec.mu (via Snapshot) while Probe is invoked under ec.probeMu
			// to prove probeMu -> mu never deadlocks concurrently with NotifyRebind / Configure.
			if c := ecRef.Load(); c != nil {
				c.mu.Lock()
				_ = c.gen
				c.mu.Unlock()
			}
			if ip == eu1 {
				return exitPeerHealth{HasTunnel: false, HasPendingHandshake: true}
			}
			return exitPeerHealth{HasTunnel: false}
		},
		WarmPeer: func(ip netip.Addr) {
			// Must be called outside both probeMu and mu: verify locking probeMu->mu succeeds.
			if c := ecRef.Load(); c != nil {
				c.probeMu.Lock()
				c.mu.Lock()
				c.mu.Unlock()
				c.probeMu.Unlock()
			}
		},
	})
	require.NoError(t, err)
	ecRef.Store(ec)

	// Deterministic check: cold eu1 fails over at +15s, NotifyRebind resets coldSince & rebindGraceUntil.
	ec.evaluateFailover(getNow())
	ec.evaluateFailover(advanceNow(15 * time.Second))
	pkt := makeAppFlowPacket(iputil.IPProtocolTCP, 42000, 443, "198.51.100.20")
	dec, gw := ec.RouteExplicit(pkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, eu2, gw)

	ec.NotifyRebind()
	assert.Nil(t, ec.healthSnap.Load(), "NotifyRebind must clear stale healthSnap")
	ec.probeMu.Lock()
	for _, ip := range []netip.Addr{eu1, eu2} {
		assert.Truef(t, ec.peerCold[ip].coldSince.IsZero(), "NotifyRebind must reset peerCold[%s].coldSince", ip)
	}
	ec.probeMu.Unlock()
	ec.mu.Lock()
	assert.False(t, ec.rebindGraceUntil.IsZero(), "NotifyRebind must open rebindGraceUntil")
	ec.mu.Unlock()

	// During rebind grace (+5s < 8s), eu1 stays optimistic/healthy instead of immediately failing over.
	ec.evaluateFailover(advanceNow(5 * time.Second))
	dec, gw = ec.RouteExplicit(pkt)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, eu1, gw)

	// Concurrent stress test under -race: monitorLoop + NotifyRebind + evaluateFailover + Configure + ReloadRouteSets.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ec.Start(ctx)
	defer func() { require.NoError(t, ec.Close()) }()

	var wg sync.WaitGroup
	stopAt := time.Now().Add(150 * time.Millisecond)

	wg.Add(4)
	go func() {
		defer wg.Done()
		for time.Now().Before(stopAt) {
			ec.NotifyRebind()
			ec.NotifyPeerDegraded(eu1)
		}
	}()
	go func() {
		defer wg.Done()
		for time.Now().Before(stopAt) {
			ec.evaluateFailover(advanceNow(time.Second))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; time.Now().Before(stopAt); i++ {
			grp := map[string][]netip.Addr{"eu": {eu1, eu2, eu3}}
			if i%2 == 1 {
				grp["eu"] = []netip.Addr{eu1, eu3, eu2}
			}
			_ = ec.Configure(ExitClientUpdate{ExitGroups: &grp})
		}
	}()
	go func() {
		defer wg.Done()
		for time.Now().Before(stopAt) {
			ec.ReloadRouteSets()
			_, _ = ec.RouteExplicit(pkt)
		}
	}()
	wg.Wait()
}

func TestExitClient_ProbeInterfacePeerHealthPendingHandshake(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	peerIP := netip.MustParseAddr("10.42.0.50")

	hsm := NewHandshakeManager(l, hm, nil, udp.NoopConn{}, HandshakeConfig{
		tryInterval:   time.Second,
		retries:       1,
		triggerBuffer: 8,
	})
	f := &Interface{
		l:                l,
		hostMap:          hm,
		handshakeManager: hsm,
	}

	h0 := probeInterfacePeerHealth(f, peerIP, time.Now())
	assert.False(t, h0.HasTunnel)
	assert.False(t, h0.HasPendingHandshake)

	// Register a pending outbound handshake for peerIP without an established HostMap tunnel.
	hsm.ix.Lock()
	hsm.ix.vpnIps[peerIP] = &ixOutbound{
		HandshakeHostInfo: HandshakeHostInfo{
			hostinfo: &HostInfo{vpnAddrs: []netip.Addr{peerIP}},
		},
	}
	hsm.ix.Unlock()
	h1 := probeInterfacePeerHealth(f, peerIP, time.Now())
	assert.False(t, h1.HasTunnel)
	assert.True(t, h1.HasPendingHandshake)
}

type fakeSpecificOverlay struct {
	overlaytest.NoopTun
	specific map[netip.Prefix]netip.Addr
	defaultG netip.Addr
}

func (d *fakeSpecificOverlay) SpecificRoutesFor(ip netip.Addr) routing.Gateways {
	ip = ip.Unmap()
	for pfx, gw := range d.specific {
		if pfx.Bits() > 0 && pfx.Contains(ip) {
			return routing.Gateways{routing.NewGateway(gw, 1)}
		}
	}
	return nil
}

func (d *fakeSpecificOverlay) RoutesFor(ip netip.Addr) routing.Gateways {
	if gws := d.SpecificRoutesFor(ip); len(gws) > 0 {
		return gws
	}
	if d.defaultG.IsValid() {
		return routing.Gateways{routing.NewGateway(d.defaultG, 1)}
	}
	return nil
}

var _ overlay.SpecificRoutesProvider = (*fakeSpecificOverlay)(nil)

func TestInside_FourStateRoutingPrecedence(t *testing.T) {
	l := test.NewLogger()
	meshNet := netip.MustParsePrefix("10.42.0.0/16")
	meshPeer := netip.MustParseAddr("10.42.0.5")
	exitDefault := netip.MustParseAddr("10.42.0.10")
	exitRS := netip.MustParseAddr("10.42.0.11")
	gwSpecific := netip.MustParseAddr("10.42.0.20")
	gwLegacyZero := netip.MustParseAddr("10.42.0.30")

	hm := newHostMap(l)
	stubIfce := &Interface{}
	for i, ip := range []netip.Addr{meshPeer, exitDefault, exitRS, gwSpecific, gwLegacyZero} {
		hi := &HostInfo{
			vpnAddrs:      []netip.Addr{ip},
			localIndexId:  uint32(i + 1),
			remoteIndexId: uint32(i + 101),
		}
		hm.unlockedAddHostInfo(hi, stubIfce)
	}
	hsm := NewHandshakeManager(l, hm, &LightHouse{amLighthouse: true}, udp.NoopConn{}, HandshakeConfig{
		tryInterval:   time.Second,
		retries:       1,
		triggerBuffer: 16,
	})

	vpnNets := &bart.Lite{}
	vpnNets.Insert(meshNet)

	// Layer 5 route_sets overlap with Layer 6 /24 unsafe_route:
	//   - 198.51.100.0/25 -> rs-via (beats Layer 6 /24!)
	//   - 198.51.100.128/26 -> rs-drop (terminal drop, beats Layer 6 /24!)
	//   - 198.51.100.192/27 -> rs-direct (terminal direct, beats Layer 6 /24!)
	//   - 198.51.100.224/27 -> only matches Layer 6 /24 unsafe_route (beats Layer 7!)
	//   - 8.8.8.8 -> only matches Layer 7 (or legacy 0.0.0.0/0 RoutesFor when NoMatch!)
	viaPath := writeTempCIDRFile(t, "inside-via.txt", "198.51.100.0/25\n")
	dropPath := writeTempCIDRFile(t, "inside-drop.txt", "198.51.100.128/26\n")
	directPath := writeTempCIDRFile(t, "inside-direct.txt", "198.51.100.192/27\n")

	reg := routetable.NewRegistry(l)
	defer reg.Close()

	dev := &fakeSpecificOverlay{
		specific: map[netip.Prefix]netip.Addr{
			netip.MustParsePrefix("198.51.100.0/24"): gwSpecific,
		},
		defaultG: gwLegacyZero,
	}

	makeIface := func(cfg ExitClientConfig) *Interface {
		t.Helper()
		ec, err := newExitClient(exitClientOptions{
			Config:             cfg,
			Logger:             l,
			RouteTableRegistry: reg,
		})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, ec.Close()) })
		return &Interface{
			l:                  l,
			inside:             dev,
			hostMap:            hm,
			handshakeManager:   hsm,
			myVpnNetworksTable: vpnNets,
			exitClient:         ec,
		}
	}

	routeSets := []ExitRouteSetConfig{
		{Name: "rs-via", Type: "cidr", Path: viaPath, Action: "via", Via: []netip.Addr{exitRS}},
		{Name: "rs-drop", Type: "cidr", Path: dropPath, Action: "drop"},
		{Name: "rs-direct", Type: "cidr", Path: directPath, Action: "direct"},
	}

	t.Run("layer5 beats layer6, layer6 beats layer7 default_action direct, direct never falls back to 0/0 RoutesFor", func(t *testing.T) {
		f := makeIface(ExitClientConfig{
			DefaultAction:         "direct",
			DefaultActionExplicit: true,
			RouteSets:             routeSets,
		})

		// Layer 1 mesh wins over everything.
		hi, ready, dec := f.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50000, 443, meshPeer.String()), nil)
		require.NotNil(t, hi)
		assert.True(t, ready)
		assert.Equal(t, exitRoutePeer, dec)
		assert.Equal(t, meshPeer, hi.vpnAddrs[0])

		// Layer 5 route_set via beats Layer 6 /24 SpecificRoutesFor.
		hi, ready, dec = f.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50001, 443, "198.51.100.10"), nil)
		require.NotNil(t, hi)
		assert.True(t, ready)
		assert.Equal(t, exitRoutePeer, dec)
		assert.Equal(t, exitRS, hi.vpnAddrs[0])

		// Layer 5 route_set drop is terminal: MUST NOT fall back to Layer 6 /24 or 0.0.0.0/0 RoutesFor.
		hi, ready, dec = f.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50002, 443, "198.51.100.130"), nil)
		assert.Nil(t, hi)
		assert.False(t, ready)
		assert.Equal(t, exitRouteDrop, dec)

		// Layer 5 route_set direct is terminal: MUST NOT fall back to Layer 6 /24 or 0.0.0.0/0 RoutesFor.
		hi, ready, dec = f.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50003, 443, "198.51.100.200"), nil)
		assert.Nil(t, hi)
		assert.False(t, ready)
		assert.Equal(t, exitRouteDirect, dec)

		// Layer 6 /24 SpecificRoutesFor beats Layer 7 default_action: direct!
		hi, ready, dec = f.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50004, 443, "198.51.100.230"), nil)
		require.NotNil(t, hi)
		assert.True(t, ready)
		assert.Equal(t, exitRoutePeer, dec)
		assert.Equal(t, gwSpecific, hi.vpnAddrs[0])

		// Layer 7 default_action: direct returns exitRouteDirect and MUST NOT fall back to 0.0.0.0/0 RoutesFor!
		hi, ready, dec = f.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50005, 443, "8.8.8.8"), nil)
		assert.Nil(t, hi)
		assert.False(t, ready)
		assert.Equal(t, exitRouteDirect, dec)
	})

	t.Run("layer6 beats layer7 default_action exit and explicit drop never falls back to 0/0 RoutesFor", func(t *testing.T) {
		fExit := makeIface(ExitClientConfig{
			DefaultAction:         "exit",
			DefaultActionExplicit: true,
			Exits:                 []netip.Addr{exitDefault},
		})
		// Layer 6 /24 beats Layer 7 default_action: exit.
		hi, ready, dec := fExit.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50010, 443, "198.51.100.230"), nil)
		require.NotNil(t, hi)
		assert.True(t, ready)
		assert.Equal(t, exitRoutePeer, dec)
		assert.Equal(t, gwSpecific, hi.vpnAddrs[0])

		// Unmatched internet destination uses Layer 7 default_action: exit (NOT 0.0.0.0/0 RoutesFor).
		hi, ready, dec = fExit.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50011, 443, "8.8.8.8"), nil)
		require.NotNil(t, hi)
		assert.True(t, ready)
		assert.Equal(t, exitRoutePeer, dec)
		assert.Equal(t, exitDefault, hi.vpnAddrs[0])

		// Explicit default_action: drop is terminal and MUST NOT fall back to 0.0.0.0/0 RoutesFor.
		fDrop := makeIface(ExitClientConfig{
			DefaultAction:         "drop",
			DefaultActionExplicit: true,
		})
		hi, ready, dec = fDrop.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50012, 443, "8.8.8.8"), nil)
		assert.Nil(t, hi)
		assert.False(t, ready)
		assert.Equal(t, exitRouteDrop, dec)
	})

	t.Run("legacy default_enabled false (exitRouteNoMatch) still falls back to 0/0 RoutesFor", func(t *testing.T) {
		fLegacy := makeIface(ExitClientConfig{
			DefaultEnabled: false,
		})
		hi, ready, dec := fLegacy.resolveInsideRoute(makeAppFlowPacket(iputil.IPProtocolTCP, 50020, 443, "8.8.8.8"), nil)
		require.NotNil(t, hi)
		assert.True(t, ready)
		assert.Equal(t, exitRoutePeer, dec)
		assert.Equal(t, gwLegacyZero, hi.vpnAddrs[0])
	})

	t.Run("consumeInsidePacket handles exitRouteDirect without falling back to RoutesFor", func(t *testing.T) {
		tunQ := &capturingTun{}
		f := makeIface(ExitClientConfig{
			DefaultAction:         "direct",
			DefaultActionExplicit: true,
		})
		f.myVpnAddrsTable = &bart.Lite{}
		f.myBroadcastAddrsTable = &bart.Lite{}
		f.firewall = &Firewall{OutboundSendReject: false}
		f.queues = []tio.Queue{tunQ}
		// Verify consumeInsidePacket completes cleanly without panic or RoutesFor fallback.
		pkt := buildIPv4(netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("8.8.8.8"), tcpSyn)
		consumeInside(f, pkt)
		assert.Empty(t, tunQ.writes)
	})
}

func TestBestFailbackCandidate_RTTHysteresis(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exits := []netip.Addr{exitA, exitB}

	t.Run("does not flap on equal RTT (6.6ms vs 6.6ms)", func(t *testing.T) {
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, RTTMs: 6.6},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 6.6},
		}
		_, ok := bestFailbackCandidate(exits, exitB, health[exitB], health)
		assert.False(t, ok)
	})

	t.Run("does not flap on small jitter (13.8ms vs 15.5ms)", func(t *testing.T) {
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, RTTMs: 13.8},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 15.5},
		}
		_, ok := bestFailbackCandidate(exits, exitB, health[exitB], health)
		assert.False(t, ok)
	})

	t.Run("does not flap when improvement is below max(5ms, 15%)", func(t *testing.T) {
		// 2.0ms vs 4.0ms is 50% faster, but only 2ms absolute (<5ms floor).
		healthLow := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, RTTMs: 2.0},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 4.0},
		}
		_, ok := bestFailbackCandidate(exits, exitB, healthLow[exitB], healthLow)
		assert.False(t, ok)

		// 90.0ms vs 100.0ms is 10ms faster (>=5ms), but only 10% (<15% margin = 15ms).
		healthHigh := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, RTTMs: 90.0},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 100.0},
		}
		_, ok = bestFailbackCandidate(exits, exitB, healthHigh[exitB], healthHigh)
		assert.False(t, ok)
	})

	t.Run("fails back to higher priority when improvement meets max(5ms, 15%)", func(t *testing.T) {
		healthAbs := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, RTTMs: 20.0},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 25.5},
		}
		cand, ok := bestFailbackCandidate(exits, exitB, healthAbs[exitB], healthAbs)
		require.True(t, ok)
		assert.Equal(t, exitA, cand)

		healthPct := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, RTTMs: 85.0},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 100.0},
		}
		cand, ok = bestFailbackCandidate(exits, exitB, healthPct[exitB], healthPct)
		require.True(t, ok)
		assert.Equal(t, exitA, cand)
	})

	t.Run("activeIdx < 0 recovers to healthy in-pool candidate without RTT margin", func(t *testing.T) {
		outOfPool := netip.MustParseAddr("10.42.0.99")
		health := map[netip.Addr]exitPeerHealth{
			outOfPool: {HasTunnel: true, Reachable: true, RTTMs: 10.0},
			exitA:     {HasTunnel: true, Reachable: true, RTTMs: 40.0},
			exitB:     {HasTunnel: true, Reachable: true, RTTMs: 25.0},
		}
		cand, ok := bestFailbackCandidate(exits, outOfPool, health[outOfPool], health)
		require.True(t, ok)
		assert.Equal(t, exitB, cand)

		// Also recovers to unmeasured healthy candidate when active is measured.
		healthUnmeasured := map[netip.Addr]exitPeerHealth{
			outOfPool: {HasTunnel: true, Reachable: true, RTTMs: 10.0},
			exitA:     {HasTunnel: true, Reachable: true, RTTMs: 0},
		}
		cand, ok = bestFailbackCandidate(exits, outOfPool, healthUnmeasured[outOfPool], healthUnmeasured)
		require.True(t, ok)
		assert.Equal(t, exitA, cand)
	})
}

func TestExitClient_BlockedExitsEnforcementAndLifecycle(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")
	exitDisc := netip.MustParseAddr("10.42.0.20")
	t0 := time.Unix(1_700_080_000, 0)

	var mu sync.Mutex
	health := map[netip.Addr]exitPeerHealth{
		exitA:    {HasTunnel: true, Reachable: true, RTTMs: 10},
		exitB:    {HasTunnel: true, Reachable: true, RTTMs: 20},
		exitC:    {HasTunnel: true, Reachable: true, RTTMs: 15},
		exitDisc: {HasTunnel: true, Reachable: true, RTTMs: 12},
	}
	var warmed []netip.Addr

	// Startup skips config-blocked exitA and selects exitB.
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction:         "exit",
			DefaultActionExplicit: true,
			Exits:                 []netip.Addr{exitA, exitB, exitC},
			BlockedExits:          []netip.Addr{exitA},
			AutoFailover:          true,
			AutoFailback:          true,
			FailoverInterval:      2 * time.Second,
			FailoverThreshold:     1,
			StandbyWarmupInterval: 10 * time.Second,
			StandbyWarmupCount:    2,
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { return t0 },
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			mu.Lock()
			defer mu.Unlock()
			return health[ip]
		},
		MapNodes: func(time.Time) []exitNatMapNode {
			return []exitNatMapNode{{VPNAddr: exitDisc, Name: "disc"}}
		},
		WarmPeer: func(ip netip.Addr) {
			mu.Lock()
			warmed = append(warmed, ip)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, ec.Close()) }()

	snap := ec.Snapshot(t0)
	assert.Equal(t, exitB, snap.ActiveExit)
	assert.Equal(t, []string{exitA.String()}, snap.ConfigBlockedExits)
	assert.Equal(t, []string{exitA.String()}, snap.BlockedExits)

	// SelectActiveExit rejects config-blocked exit without mutating state.
	err = ec.SelectActiveExit(exitA)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked")
	assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)

	// UnblockExit refuses config-blocked exit.
	_, err = ec.UnblockExit(exitA)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "config")

	// Standby warmup skips blocked exitA and warms unblocked standby exitC.
	ec.warmStandbyExits()
	mu.Lock()
	assert.NotContains(t, warmed, exitA)
	assert.Contains(t, warmed, exitC)
	warmed = nil
	mu.Unlock()

	// Select exitB manually, then BlockExit(exitB): must immediately fail over to exitC with reason "blocked" and clear manualExit.
	require.NoError(t, ec.SelectActiveExit(exitB))
	assert.Equal(t, exitB.String(), ec.Snapshot(t0).ManualExit)

	snap, err = ec.BlockExit(exitB)
	require.NoError(t, err)
	assert.Equal(t, exitC, snap.ActiveExit)
	assert.Empty(t, snap.ManualExit)
	assert.Equal(t, "blocked", snap.LastSwitchReason)
	assert.Equal(t, []string{exitB.String()}, snap.LocalBlockedExits)
	assert.Equal(t, []string{exitA.String(), exitB.String()}, snap.BlockedExits)

	// SelectActiveExit rejects locally blocked exitB too.
	err = ec.SelectActiveExit(exitB)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked")

	// Block discovered exit that is not in Exits; verify availableExits & Status include all blocked exits with flags.
	_, err = ec.BlockExit(exitDisc)
	require.NoError(t, err)

	st := ec.Status(t0)
	require.NotNil(t, st)
	assert.Equal(t, []string{exitA.String(), exitB.String(), exitDisc.String()}, st.BlockedExits)
	assert.Equal(t, []string{exitA.String()}, st.ConfigBlockedExits)
	assert.Equal(t, []string{exitB.String(), exitDisc.String()}, st.LocalBlockedExits)

	byIP := make(map[netip.Addr]ExitNodeView, len(st.AvailableExits))
	for _, v := range st.AvailableExits {
		byIP[v.VPNIP] = v
	}
	require.Contains(t, byIP, exitA)
	assert.True(t, byIP[exitA].Blocked)
	assert.True(t, byIP[exitA].BlockedByConfig)
	require.Contains(t, byIP, exitB)
	assert.True(t, byIP[exitB].Blocked)
	assert.False(t, byIP[exitB].BlockedByConfig)
	require.Contains(t, byIP, exitDisc)
	assert.True(t, byIP[exitDisc].Blocked)
	assert.False(t, byIP[exitDisc].BlockedByConfig)

	// Auto-failover and auto-failback never pick blocked exits even if they have lower RTT.
	ec.SetExitPool([]netip.Addr{exitA, exitB, exitC})
	ec.evaluateFailover(t0.Add(2 * time.Second))
	assert.Equal(t, exitC, ec.Snapshot(t0).ActiveExit)

	// Blocking the last remaining exit (exitC) leaves ActiveExit invalid (zero) and routes drop.
	snap, err = ec.BlockExit(exitC)
	require.NoError(t, err)
	assert.False(t, snap.ActiveExit.IsValid())
	assert.Equal(t, "blocked", snap.LastSwitchReason)
	dec, _ := ec.RouteDefault(makeAppFlowPacket(iputil.IPProtocolTCP, 50000, 443, "1.1.1.1"))
	assert.Equal(t, exitRouteDrop, dec)

	// Unblocking exitB restores availability via failover/SetLocalBlockedExits.
	snap, err = ec.UnblockExit(exitB)
	require.NoError(t, err)
	assert.NotContains(t, snap.BlockedExits, exitB.String())
	ec.evaluateFailover(t0.Add(4 * time.Second))
	assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)

	// SetLocalBlockedExits(nil) clears local blocks while preserving config blocks.
	snap, err = ec.SetLocalBlockedExits(nil)
	require.NoError(t, err)
	assert.Empty(t, snap.LocalBlockedExits)
	assert.Equal(t, []string{exitA.String()}, snap.BlockedExits)
}
