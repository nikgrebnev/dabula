package nebula

import (
	"bytes"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var oneRelay = []netip.Addr{netip.MustParseAddr("172.1.1.2")}

func probePeer(t *testing.T, addr string, relays ...string) *HostInfo {
	t.Helper()
	hi := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr(addr)}}
	r := netip.MustParseAddrPort("10.1.1.5:4242")
	hi.remote.Store(&remoteVia{addr: r})
	for _, relay := range relays {
		hi.relayState.InsertRelayTo(netip.MustParseAddr(relay))
	}
	return hi
}

func Test_PathProbe_LegsCoverEveryPath(t *testing.T) {
	two := []netip.Addr{netip.MustParseAddr("172.1.1.2"), netip.MustParseAddr("172.1.1.3")}
	one := two[:1]
	hi := probePeer(t, "172.1.1.9", "172.1.1.2", "172.1.1.3")
	now := time.Now()

	legs := hi.startPathProbe(7, now, two, 0)
	assert.Len(t, legs, 3, "one leg for the direct remote and one per relay")
	assert.False(t, legs[0].relay.IsValid(), "leg 0 is always the direct remote")
	assert.Equal(t, two[0], legs[1].relay)
	assert.Equal(t, two[1], legs[2].relay)

	// Single-path peers are measured in measureOnly mode for observability.
	single := probePeer(t, "172.1.1.9").startPathProbe(8, now, nil, 0)
	assert.Len(t, single, 1)
	assert.False(t, single[0].relay.IsValid())

	relayOnly := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("172.1.1.9")}}
	oneRelayLeg := relayOnly.startPathProbe(9, now, one, 0)
	assert.Len(t, oneRelayLeg, 1)
	assert.Equal(t, one[0], oneRelayLeg[0].relay)
	assert.True(t, relayOnly.probe.measureOnly)

	assert.Nil(t, relayOnly.startPathProbe(11, now, nil, 0), "no remote and no relay means no round")

	legs = relayOnly.startPathProbe(10, now, two, 0)
	assert.Len(t, legs, 2, "relay against relay is a valid comparison")
	assert.Equal(t, two[0], legs[0].relay)
}

func Test_PathProbe_MatchesReplyToLeg(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 0)

	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(5*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(7, 0), now.Add(80*time.Millisecond))

	// Stale round, empty payload, and out-of-range leg index are ignored.
	hi.notePathProbeReply(pathProbePayload(6, 1), now.Add(time.Millisecond))
	hi.notePathProbeReply([]byte(""), now.Add(time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(7, 99), now.Add(time.Millisecond))

	p := hi.takePathProbe(now.Add(100 * time.Millisecond))
	if assert.NotNil(t, p) {
		direct, ok := p.leg(pathKey{})
		assert.True(t, ok)
		assert.Equal(t, 80*time.Millisecond, direct.rtt)

		best, ok := p.best()
		assert.True(t, ok)
		assert.Equal(t, netip.MustParseAddr("172.1.1.2"), best.relay)
		assert.Equal(t, 5*time.Millisecond, best.rtt)
	}

	assert.Nil(t, hi.takePathProbe(now.Add(time.Second)), "a round is only taken once")
}

func Test_PathProbe_FirstReplyIsTheMeasurement(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 0)

	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(5*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(500*time.Millisecond))

	p := hi.takePathProbe(now.Add(pathProbeWait))
	if assert.NotNil(t, p) {
		assert.Equal(t, 5*time.Millisecond, p.legs[1].rtt)
	}
}

func Test_PathProbe_RoundStaysOpenUntilAnsweredOrTimedOut(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 0)

	hi.notePathProbeReply(pathProbePayload(7, 0), now.Add(time.Millisecond))
	assert.Nil(t, hi.takePathProbe(now.Add(time.Second)))

	p := hi.takePathProbe(now.Add(pathProbeWait))
	if assert.NotNil(t, p) {
		assert.False(t, p.legs[1].got)
		assert.Contains(t, p.describe(), "relay 172.1.1.2=no reply")
	}
}

func Test_PathProbe_SilentRoundJudgedEarly(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 0)

	// No leg answered yet -> stays open.
	assert.Nil(t, hi.takeSilentPathProbe())

	// Relay answered while direct timed out -> takeSilentPathProbe returns immediately.
	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(10*time.Millisecond))
	p := hi.takeSilentPathProbe()
	require.NotNil(t, p)
	assert.False(t, p.legs[0].got)
	assert.True(t, p.legs[1].got)
}

func Test_PathProbe_DueAndEmergencyGating(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()

	assert.True(t, hi.probeDue(now, time.Minute))
	assert.False(t, hi.probeDue(now.Add(time.Second), time.Minute))

	// A recent routine probe must not block the first emergency failover probe.
	assert.True(t, hi.emergencyProbeCanStart(now.Add(time.Second), emergencyProbeCooldown))
	assert.True(t, hi.emergencyProbeDue(now.Add(time.Second), emergencyProbeCooldown))
	assert.False(t, hi.emergencyProbeCanStart(now.Add(2*time.Second), emergencyProbeCooldown))
	assert.True(t, hi.emergencyProbeCanStart(now.Add(time.Second+emergencyProbeCooldown), emergencyProbeCooldown))

	hi.startPathProbe(1, now, oneRelay, 0)
	assert.False(t, hi.probeDue(now.Add(time.Hour), time.Minute))
	assert.False(t, hi.emergencyProbeCanStart(now.Add(time.Hour), emergencyProbeCooldown))

	hi.takePathProbe(now.Add(pathProbeWait))
	assert.True(t, hi.probeDue(now.Add(time.Hour), time.Minute))
}

func Test_PathProbe_PreferenceSurvivesRehandshake(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	prev := probePeer(t, "172.1.1.9", "172.1.1.2")
	next := probePeer(t, "172.1.1.9", "172.1.1.2")

	carryPathPreference(prev, next)
	assert.False(t, next.PinnedRelay().IsValid())

	prev.pinRelay(relay)
	carryPathPreference(prev, next)
	assert.Equal(t, relay, next.PinnedRelay())

	carryPathPreference(nil, next)
	assert.Equal(t, relay, next.PinnedRelay())
	carryPathPreference(next, next)
	assert.Equal(t, relay, next.PinnedRelay())
}

func Test_PathProbe_PinIsVisibleInControl(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	hi.SetRemotes(NewRemoteList(nil, nil))

	assert.False(t, copyHostInfo(hi, nil).PinnedRelay.IsValid())

	hi.pinRelay(relay)
	assert.Equal(t, relay, copyHostInfo(hi, nil).PinnedRelay)
}

func Test_PathProbe_DataPathHonoursThePin(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	f := &Interface{hostMap: hm, l: l}

	relayAddr := netip.MustParseAddr("10.0.0.2")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	relayHI := &HostInfo{
		vpnAddrs:     []netip.Addr{relayAddr},
		localIndexId: 1,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	relayHI.relayState.InsertRelay(peerAddr, 100, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 100, PeerAddr: peerAddr,
	})
	hm.unlockedAddHostInfo(relayHI, f)

	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
	direct := netip.MustParseAddrPort("192.0.2.30:4242")
	peer.remote.Store(&remoteVia{addr: direct})
	peer.relayState.InsertRelayTo(relayAddr)

	hi, r := f.relayForSending(peer)
	assert.Nil(t, hi)
	assert.Nil(t, r)

	peer.pinRelay(relayAddr)
	hi, r = f.relayForSending(peer)
	if assert.NotNil(t, hi) {
		assert.Equal(t, relayHI, hi)
		assert.Equal(t, uint32(100), r.LocalIndex)
	}

	// A stale pin falls back to direct instead of dropping traffic.
	peer.relayState.DeleteRelay(relayAddr)
	hi, _ = f.relayForSending(peer)
	assert.Nil(t, hi)

	// Relay-only peer without a pin uses any available relay.
	peer.relayState.InsertRelayTo(relayAddr)
	peer.pinRelay(netip.Addr{})
	peer.remote.Store(nil)
	hi, _ = f.relayForSending(peer)
	assert.NotNil(t, hi)

	// Requesting an unheld relay does not silently fall back to another relay.
	hi, _ = f.resolveRelay(peer, netip.MustParseAddr("10.0.0.9"))
	assert.Nil(t, hi)
}

func Test_PathProbe_PinDoesNotStrandARelayOnlyPeer(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	f := &Interface{hostMap: hm, l: l}

	goneAddr := netip.MustParseAddr("10.0.0.2")
	liveAddr := netip.MustParseAddr("10.0.0.6")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	liveHI := &HostInfo{
		vpnAddrs:     []netip.Addr{liveAddr},
		localIndexId: 2,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	liveHI.relayState.InsertRelay(peerAddr, 200, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 200, PeerAddr: peerAddr,
	})
	hm.unlockedAddHostInfo(liveHI, f)

	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
	peer.relayState.InsertRelayTo(goneAddr)
	peer.relayState.InsertRelayTo(liveAddr)
	peer.pinRelay(goneAddr)

	hi, r := f.relayForSending(peer)
	if assert.NotNil(t, hi) {
		assert.Equal(t, liveHI, hi)
		assert.Equal(t, uint32(200), r.LocalIndex)
	}
	assert.False(t, peer.PinnedRelay().IsValid())

	hi, _ = f.relayForSending(peer)
	assert.Equal(t, liveHI, hi)
}

func Test_PathProbe_AsksForARelayItLost(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	rm := &relayManager{l: l, hostmap: hm}
	rm.useRelays.Store(true)

	relayAddr := netip.MustParseAddr("10.0.0.2")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	f := &Interface{
		hostMap:      hm,
		l:            l,
		relayManager: rm,
		myVpnAddrs:   []netip.Addr{netip.MustParseAddr("10.0.0.21")},
	}
	cm := &connectionManager{l: l, intf: f, hostMap: hm}

	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}

	cm.askForRelay(peer, relayAddr)
	assert.Empty(t, hm.Relays)

	relayHI := &HostInfo{
		vpnAddrs:     []netip.Addr{relayAddr},
		localIndexId: 1,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
		ConnectionState: &ConnectionState{
			peerCert: &cert.CachedCertificate{Certificate: &dummyCert{version: cert.Version2}},
		},
	}
	remote := netip.MustParseAddrPort("198.51.100.138:4242")
	relayHI.remote.Store(&remoteVia{addr: remote})
	hm.unlockedAddHostInfo(relayHI, f)

	cm.askForRelay(peer, relayAddr)
	_, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok)

	before := len(hm.Relays)
	cm.askForRelay(peer, relayAddr)
	assert.Len(t, hm.Relays, before)
	again, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok)
	assert.Equal(t, Requested, again.State)

	relayHI.relayState.UpdateRelayForByIpState(peerAddr, Disestablished)
	cm.askForRelay(peer, relayAddr)
	back, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok)
	assert.Equal(t, Requested, back.State)

	relayHI.relayState.UpdateRelayForByIpState(peerAddr, Established)
	cm.askForRelay(peer, relayAddr)
	still, _ := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.Equal(t, Established, still.State)

	rm.useRelays.Store(false)
	other := netip.MustParseAddr("10.0.0.55")
	cm.askForRelay(&HostInfo{vpnAddrs: []netip.Addr{other}}, relayAddr)
	_, ok = relayHI.relayState.QueryRelayForByIp(other)
	assert.False(t, ok)
}

func Test_PathProbe_LogNamesThePathInUse(t *testing.T) {
	relay := netip.MustParseAddr("10.0.0.2")
	hi := probePeer(t, "10.0.0.54", "10.0.0.2")

	assert.Contains(t, describeCarriedPath(hi, ViaSender{}), "direct")

	hi.pinRelay(relay)
	assert.Equal(t, "relay via 10.0.0.2", describeCarriedPath(hi, ViaSender{}))

	hi.relayState.DeleteRelay(relay)
	assert.Contains(t, describeCarriedPath(hi, ViaSender{}), "direct")
}

func Test_PathProbe_PreferenceFollowsThePrimary(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	cm := &connectionManager{l: l, hostMap: hm}

	relay := netip.MustParseAddr("10.0.0.2")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	old := probePeer(t, "10.0.0.54", "10.0.0.2")
	old.localIndexId = 1
	promoted := probePeer(t, "10.0.0.54", "10.0.0.2")
	promoted.localIndexId = 2

	f := &Interface{hostMap: hm, l: l}
	hm.unlockedAddHostInfo(promoted, f)
	hm.unlockedAddHostInfo(old, f)
	assert.Equal(t, old, hm.Hosts[peerAddr])

	old.pinRelay(relay)
	cm.swapPrimary(promoted, old)

	assert.Equal(t, relay, promoted.PinnedRelay())
}

func Test_RelayState_HasRelay(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	assert.True(t, hi.relayState.hasRelay(netip.MustParseAddr("172.1.1.2")))
	assert.False(t, hi.relayState.hasRelay(netip.MustParseAddr("172.1.1.3")))
}

func Test_ConnectionManager_JudgePathProbe(t *testing.T) {
	l := test.NewLogger()
	cm := &connectionManager{l: l}
	cm.pathProbeMargin.Store(int64(10 * time.Millisecond))

	relay := netip.MustParseAddr("172.1.1.2")
	round := func(directRTT, relayRTT time.Duration, directAnswered, relayAnswered bool) *pathProbeState {
		return &pathProbeState{
			round:   1,
			started: time.Now(),
			legs: []probeLeg{
				{rtt: directRTT, got: directAnswered},
				{relay: relay, rtt: relayRTT, got: relayAnswered},
			},
		}
	}
	peer := func() *HostInfo { return probePeer(t, "172.1.1.9", "172.1.1.2") }

	// A relay beating direct by more than the margin takes over.
	hi := peer()
	cm.judgePathProbe(hi, round(80*time.Millisecond, 5*time.Millisecond, true, true))
	assert.Equal(t, relay, hi.PinnedRelay())

	// A margin-sized advantage does not switch paths.
	hi = peer()
	cm.judgePathProbe(hi, round(20*time.Millisecond, 15*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid())

	// Recovering direct path releases the pin.
	hi = peer()
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(5*time.Millisecond, 80*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid())

	// Unanswering direct path fails over immediately without waiting for margin.
	hi = peer()
	cm.judgePathProbe(hi, round(0, 80*time.Millisecond, false, true))
	assert.Equal(t, relay, hi.PinnedRelay())

	// Silence from every leg changes nothing.
	hi = peer()
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(0, 0, false, false))
	assert.Equal(t, relay, hi.PinnedRelay())

	// A single jitter spike does not move traffic once rolling medians are established.
	hi = peer()
	for range 3 {
		cm.judgePathProbe(hi, round(8*time.Millisecond, 40*time.Millisecond, true, true))
	}
	assert.False(t, hi.PinnedRelay().IsValid())
	cm.judgePathProbe(hi, round(90*time.Millisecond, 5*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid())

	// A path silent in the current round cannot win on remembered historical medians.
	hi = peer()
	hi.pinRelay(relay)
	for range 3 {
		cm.judgePathProbe(hi, round(5*time.Millisecond, 40*time.Millisecond, true, true))
	}
	assert.False(t, hi.PinnedRelay().IsValid())
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(0, 180*time.Millisecond, false, true))
	assert.Equal(t, relay, hi.PinnedRelay())

	// A sustained difference over multiple rounds moves traffic.
	for range 3 {
		cm.judgePathProbe(hi, round(90*time.Millisecond, 5*time.Millisecond, true, true))
	}
	assert.Equal(t, relay, hi.PinnedRelay())
}

func Test_PathProbe_StatsSurviveRehandshake(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	direct := pathKey{}
	viaA := pathKey{relay: relay}
	at := time.Now()
	stat := func(rtt time.Duration) pathStat {
		var s pathStat
		s.record(rtt, true, at)
		return s
	}
	ms := time.Millisecond

	tests := []struct {
		name string
		prev map[pathKey]pathStat
		next map[pathKey]pathStat
		want map[pathKey]time.Duration
	}{
		{"nothing measured", nil, nil, nil},
		{"carried", map[pathKey]pathStat{direct: stat(5 * ms), viaA: stat(20 * ms)}, nil,
			map[pathKey]time.Duration{direct: 5 * ms, viaA: 20 * ms}},
		{"next measured its own", map[pathKey]pathStat{direct: stat(5 * ms)},
			map[pathKey]pathStat{direct: stat(7 * ms)}, map[pathKey]time.Duration{direct: 7 * ms}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prev := probePeer(t, "172.1.1.9", "172.1.1.2")
			next := probePeer(t, "172.1.1.9", "172.1.1.2")
			prev.pathStats, next.pathStats = tc.prev, tc.next
			carryPathPreference(prev, next)
			assert.Len(t, next.pathStats, len(tc.want))
			for k, w := range tc.want {
				got, ok := next.pathTypical(k)
				assert.True(t, ok)
				assert.Equal(t, w, got)
			}
		})
	}

	t.Run("copy is independent", func(t *testing.T) {
		prev := probePeer(t, "172.1.1.9", "172.1.1.2")
		next := probePeer(t, "172.1.1.9", "172.1.1.2")
		prev.pathStats = map[pathKey]pathStat{direct: stat(5 * ms)}
		carryPathPreference(prev, next)
		prev.pathStats[viaA] = stat(20 * ms)
		assert.Len(t, next.pathStats, 1)
	})

	t.Run("guards", func(t *testing.T) {
		next := probePeer(t, "172.1.1.9", "172.1.1.2")
		next.pathStats = map[pathKey]pathStat{direct: stat(7 * ms)}
		carryPathPreference(nil, next)
		carryPathPreference(next, next)
		got, ok := next.pathTypical(direct)
		assert.True(t, ok)
		assert.Equal(t, 7*ms, got)
		assert.Len(t, next.pathStats, 1)
	})
}

func Test_PathProbe_CarryDuringARound(t *testing.T) {
	prev := probePeer(t, "172.1.1.9", "172.1.1.2")
	round := &pathProbeState{started: time.Now(), legs: []probeLeg{
		{rtt: time.Millisecond, got: true},
		{relay: netip.MustParseAddr("172.1.1.2"), rtt: 2 * time.Millisecond, got: true},
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			prev.notePathRound(round)
		}
	}()
	for range 200 {
		next := probePeer(t, "172.1.1.9", "172.1.1.2")
		carryPathPreference(prev, next)
		next.pathTypical(pathKey{})
	}
	<-done
}

func Test_ConnectionManager_MeasureOnlyNeverPins(t *testing.T) {
	l := test.NewLogger()
	cm := &connectionManager{l: l}
	cm.pathProbeMargin.Store(int64(10 * time.Millisecond))
	relayA := netip.MustParseAddr("172.1.1.2")

	tests := []struct {
		name   string
		pinned netip.Addr
		leg    probeLeg
		lossy  bool
	}{
		{"direct answered", netip.Addr{}, probeLeg{rtt: 5 * time.Millisecond, got: true}, false},
		{"relay answered", netip.Addr{}, probeLeg{relay: relayA, rtt: 5 * time.Millisecond, got: true}, false},
		{"pinned and lost", relayA, probeLeg{relay: relayA}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hi := probePeer(t, "172.1.1.9", "172.1.1.2")
			if tc.pinned.IsValid() {
				hi.pinRelay(tc.pinned)
			}
			now := time.Now()
			var legs []probeLeg
			if tc.leg.relay.IsValid() {
				hi.remote.Store(nil)
				legs = hi.startPathProbe(1, now, []netip.Addr{tc.leg.relay}, 0)
			} else {
				legs = hi.startPathProbe(1, now, nil, 0)
			}
			require.Len(t, legs, 1)
			p := hi.probe
			require.True(t, p.measureOnly)
			p.legs[0].rtt, p.legs[0].got = tc.leg.rtt, tc.leg.got

			cm.judgePathProbe(hi, p)

			assert.Equal(t, tc.pinned, hi.PinnedRelay())
			stats := hi.copyPathStats()
			st, ok := stats[pathKey{relay: tc.leg.relay}]
			require.True(t, ok)
			assert.Equal(t, tc.lossy, st.lossRatio() > 0)
		})
	}
}

func Test_RelayManager_UseMapReload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	rm := &relayManager{l: l}

	require.NoError(t, c.LoadString("relay:\n  am_relay: false\n"))
	require.NoError(t, rm.reload(c, true))
	assert.False(t, rm.GetUseMap(), "off without the key")

	res := c.ReloadConfigString("relay:\n  use_map: true\n")
	require.NoError(t, res.Err)
	require.NoError(t, rm.reload(c, false))
	assert.True(t, rm.GetUseMap(), "a change of only use_map is picked up")

	res = c.ReloadConfigString("relay:\n  use_map: false\n")
	require.NoError(t, res.Err)
	require.NoError(t, rm.reload(c, false))
	assert.False(t, rm.GetUseMap(), "a reload can turn it off again")
}

type mapProbeFixture struct {
	cm     *connectionManager
	peer   *HostInfo
	rm     *relayManager
	hm     *HostMap
	hsm    *HandshakeManager
	relays map[string]netip.Addr
}

func newMapProbeFixture(t *testing.T) *mapProbeFixture {
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	l := lh.l
	lh.ifce = &mockEncWriter{}
	hm := newHostMap(l)
	rm := &relayManager{l: l, hostmap: hm}
	rm.useRelays.Store(true)
	f := &Interface{
		hostMap:      hm,
		l:            l,
		relayManager: rm,
		lightHouse:   lh,
		myVpnAddrs:   []netip.Addr{netip.MustParseAddr("10.128.0.1")},
	}
	hsm := NewHandshakeManager(l, hm, lh, &udp.NoopConn{}, defaultHandshakeConfig)
	hsm.f = f
	f.handshakeManager = hsm

	fx := &mapProbeFixture{rm: rm, hm: hm, hsm: hsm, relays: map[string]netip.Addr{}}
	for i, n := range []string{"R1", "H1", "H2", "H3", "H4"} {
		fx.relays[n] = netip.MustParseAddr("10.128.1." + string(rune('1'+i)))
	}
	p := netip.MustParseAddr("10.128.2.1")
	fx.peer = &HostInfo{vpnAddrs: []netip.Addr{p}}
	fx.peer.relayState.InsertRelayTo(fx.relays["R1"])

	var ds []detour
	for _, n := range []string{"H1", "H2", "H3", "H4"} {
		ds = append(ds, detour{Target: p, Relay: fx.relays[n]})
	}
	lh.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{p: ds}})
	fx.cm = &connectionManager{l: l, intf: f, hostMap: hm}
	return fx
}

func (fx *mapProbeFixture) tunnel(name string, established bool) {
	h := &HostInfo{
		vpnAddrs:     []netip.Addr{fx.relays[name]},
		localIndexId: uint32(len(fx.hm.Hosts) + 1),
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	if established {
		h.relayState.relayForByAddr[fx.peer.vpnAddrs[0]] = &Relay{State: Established, PeerAddr: fx.peer.vpnAddrs[0]}
	}
	fx.hm.Hosts[fx.relays[name]] = h
}

func Test_ProbeCandidates_Map(t *testing.T) {
	tests := []struct {
		name        string
		useMap      bool
		noLH        bool
		h1IsR1      bool
		established []string
		noTunnel    []string
		want        []string
		handshook   []string
	}{
		{name: "off", established: []string{"R1", "H1"}, want: []string{"R1"}},
		{name: "on", useMap: true, established: []string{"R1", "H1", "H2", "H3"}, want: []string{"R1", "H1", "H2", "H3"}},
		{name: "on, only R1 carries", useMap: true, established: []string{"R1"}, want: []string{"R1"}},
		{name: "H1 is R1", useMap: true, h1IsR1: true, established: []string{"R1", "H2"}, want: []string{"R1", "H2"}},
		{name: "no tunnel to H1", useMap: true, established: []string{"R1", "H2"}, noTunnel: []string{"H1"}, want: []string{"R1", "H2"}, handshook: []string{"H1"}},
		{name: "no lighthouse", useMap: true, noLH: true, established: []string{"R1", "H1"}, want: []string{"R1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newMapProbeFixture(t)
			fx.rm.useMap.Store(tc.useMap)
			if tc.h1IsR1 {
				fx.relays["H1"] = fx.relays["R1"]
				p := fx.peer.vpnAddrs[0]
				fx.cm.intf.lightHouse.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{p: {
					{Target: p, Relay: fx.relays["R1"]}, {Target: p, Relay: fx.relays["H2"]}}}})
			}
			for _, n := range []string{"R1", "H1", "H2", "H3", "H4"} {
				if slices.Contains(tc.noTunnel, n) || (tc.h1IsR1 && n == "H1") {
					continue
				}
				fx.tunnel(n, slices.Contains(tc.established, n))
			}
			if tc.noLH {
				fx.cm.intf.lightHouse = nil
			}

			got := fx.cm.probeCandidates(fx.peer, lmT0)
			var want []netip.Addr
			for _, n := range tc.want {
				want = append(want, fx.relays[n])
			}
			assert.Equal(t, want, got)

			for _, n := range tc.handshook {
				assert.True(t, fx.hsm.hasPendingVpnAddr(fx.relays[n]), "a handshake to %s must be started", n)
			}
			if len(tc.handshook) == 0 {
				assert.Zero(t, fx.hsm.ix.pendingHostsLen()+fx.hsm.kem.pendingHostsLen())
			}
		})
	}
}

func Test_MapWarrants(t *testing.T) {
	x, y := netip.MustParseAddr("10.128.1.1"), netip.MustParseAddr("10.128.1.2")
	none := netip.Addr{}
	tests := []struct {
		name     string
		seen     netip.Addr
		seenCost uint32
		o        mapObs
		warrants bool
	}{
		{"not pinned", none, 0, mapObs{cost: 20000, listed: true, any: true}, false},
		{"same", x, 20000, mapObs{pinned: x, cost: 20000, listed: true, any: true}, false},
		{"just under double", x, 20000, mapObs{pinned: x, cost: 39000, listed: true, any: true}, false},
		{"double", x, 20000, mapObs{pinned: x, cost: 40000, listed: true, any: true}, true},
		{"vanished", x, 20000, mapObs{pinned: x, any: true}, true},
		{"no detours at all", x, 20000, mapObs{pinned: x}, false},
		{"baseline for another relay", y, 20000, mapObs{pinned: x, cost: 90000, listed: true, any: true}, false},
		{"first observation", none, 0, mapObs{pinned: x, cost: 20000, listed: true, any: true}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.warrants, mapWarrants(tc.seen, tc.seenCost, tc.o))
		})
	}
}

func Test_HostInfo_NoteMap(t *testing.T) {
	x := netip.MustParseAddr("10.128.1.1")
	hi := probePeer(t, "10.128.2.1")
	at := func(s int) time.Time { return lmT0.Add(time.Duration(s) * time.Second) }
	obs := func(cost uint32, listed bool) mapObs {
		return mapObs{pinned: x, cost: cost, listed: listed, any: true}
	}
	hi.lastProbeAt = at(0)

	assert.False(t, hi.noteMap(obs(20000, true), at(0)), "baseline only")
	assert.True(t, hi.noteMap(obs(0, false), at(1)), "relay vanished")
	assert.True(t, hi.lastProbeAt.IsZero(), "the probe is due")
	assert.False(t, hi.noteMap(obs(0, false), at(11)), "same change is not warned twice")
	assert.False(t, hi.noteMap(obs(20000, true), at(13)), "back, new baseline")
	assert.False(t, hi.noteMap(obs(45000, true), at(18)), "doubled but within 30s cooldown")
	assert.True(t, hi.noteMap(obs(46000, true), at(32)), "still doubled once cooldown expires")
}

func Test_HostInfo_NoteMapGradualDegradation(t *testing.T) {
	r1 := netip.MustParseAddr("10.128.1.1")
	hi := probePeer(t, "10.128.2.1")
	t0 := time.Unix(2000, 0)

	assert.False(t, hi.noteMap(mapObs{pinned: r1, cost: 10000, listed: true, any: true}, t0))
	assert.False(t, hi.noteMap(mapObs{pinned: r1, cost: 14000, listed: true, any: true}, t0.Add(5*time.Second)))
	assert.False(t, hi.noteMap(mapObs{pinned: r1, cost: 19000, listed: true, any: true}, t0.Add(10*time.Second)))
	assert.True(t, hi.noteMap(mapObs{pinned: r1, cost: 20000, listed: true, any: true}, t0.Add(15*time.Second)),
		"gradual degradation from 10ms baseline to 20ms trips 2x")

	// Spike during 30s cooldown is held back, then fires after cooldown expires.
	assert.False(t, hi.noteMap(mapObs{pinned: r1, cost: 45000, listed: true, any: true}, t0.Add(25*time.Second)))
	assert.True(t, hi.noteMap(mapObs{pinned: r1, cost: 45000, listed: true, any: true}, t0.Add(46*time.Second)))
}

func Test_MaybePathProbe_EarlyWarning(t *testing.T) {
	fx := newMapProbeFixture(t)
	fx.rm.useMap.Store(true)
	fx.cm.pathProbeInterval.Store(int64(2 * time.Minute))
	lh := fx.cm.intf.lightHouse
	b, x, y := netip.MustParseAddr(nmB), netip.MustParseAddr(nmX), netip.MustParseAddr(nmC)
	self := lh.selfAddr()

	fx.peer.vpnAddrs = []netip.Addr{b}
	fx.peer.ConnectionState = &ConnectionState{}
	r := netip.MustParseAddrPort("10.1.1.5:4242")
	fx.peer.remote.Store(&remoteVia{addr: r})
	fx.peer.pinRelay(x)

	// Local copy of the map: B is reachable through Y only; the X-B link is gone.
	lh.nodeMap.apply(self, 1, 0, []*LinkEntry{linkEntry(nmC, "", 1000, 0)}, lmT0)
	lh.nodeMap.apply(y, 1, linkFlagAmRelay,
		[]*LinkEntry{linkEntry(self.String(), "", 1000, 0), linkEntry(nmB, "", 1000, 0)}, lmT0)
	lh.nodeMap.apply(b, 1, 0, []*LinkEntry{linkEntry(nmC, "", 1000, 0)}, lmT0)

	// Baseline from an earlier look when X was a detour for B.
	fx.peer.noteMap(mapObs{pinned: x, cost: 20000, listed: true, any: true}, lmT0)
	now := lmT0.Add(10 * time.Second) // detour cache is older than 5s
	fx.peer.lastProbeAt = now.Add(-10 * time.Second)

	fx.cm.maybePathProbe(fx.peer, make([]byte, 2048), make([]byte, 2048), now, false)
	require.NotNil(t, fx.peer.probe, "a round was opened in the same pass")
	assert.Equal(t, now, fx.peer.mapWarnAt)
}

func Test_ConnectionManager_PathProbeSpreadReload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("timers:\n  path_probe_interval: 30s\n  path_probe_spread: 15\n"))
	cm, err := newConnectionManagerFromConfig(l, c, newHostMap(l), nil)
	require.NoError(t, err)
	assert.Equal(t, int64(15), cm.pathProbeSpread.Load())

	// Changing only path_probe_spread must take effect on HUP reload.
	res := c.ReloadConfigString("timers:\n  path_probe_interval: 30s\n  path_probe_spread: 25\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, int64(25), cm.pathProbeSpread.Load())
}

func Test_ConnectionManager_JudgePathProbe_DirectReturnAntiFlap(t *testing.T) {
	l := test.NewLogger()
	cm := &connectionManager{l: l}
	cm.pathProbeMargin.Store(int64(10 * time.Millisecond))
	cm.pathProbeSpread.Store(15)

	relay := netip.MustParseAddr("172.1.1.2")
	round := func(directRTT, relayRTT time.Duration, directAnswered, relayAnswered bool) *pathProbeState {
		return &pathProbeState{
			round:   1,
			started: time.Now(),
			legs: []probeLeg{
				{rtt: directRTT, got: directAnswered},
				{relay: relay, rtt: relayRTT, got: relayAnswered},
			},
		}
	}

	t.Run("releases pinned relay after consecutive clean direct rounds within cap", func(t *testing.T) {
		hi := probePeer(t, "172.1.1.9", "172.1.1.2")
		hi.pinRelay(relay)

		// Direct matches relay (within margin=10ms, so margin alone would stay pinned).
		// Must wait for pathProbeRounds consecutive clean answers before releasing.
		cm.judgePathProbe(hi, round(20*time.Millisecond, 20*time.Millisecond, true, true))
		assert.Equal(t, relay, hi.PinnedRelay())
		cm.judgePathProbe(hi, round(20*time.Millisecond, 20*time.Millisecond, true, true))
		assert.Equal(t, relay, hi.PinnedRelay())
		cm.judgePathProbe(hi, round(20*time.Millisecond, 20*time.Millisecond, true, true))
		assert.False(t, hi.PinnedRelay().IsValid(), "3 clean rounds matching relay should release pin")
	})

	t.Run("lossy direct path does not release pinned relay", func(t *testing.T) {
		hi := probePeer(t, "172.1.1.9", "172.1.1.2")
		hi.pinRelay(relay)

		cm.judgePathProbe(hi, round(0, 20*time.Millisecond, false, true))
		cm.judgePathProbe(hi, round(18*time.Millisecond, 20*time.Millisecond, true, true))
		cm.judgePathProbe(hi, round(18*time.Millisecond, 20*time.Millisecond, true, true))
		assert.Equal(t, relay, hi.PinnedRelay(), "recent loss must keep relay pinned")
	})

	t.Run("spreadCap prevents flapping when relay beats direct by more than margin", func(t *testing.T) {
		// Margin 2ms, spread 15%, relay 100ms, direct 105ms:
		// spread% would be 15ms, but spreadCap = min(15ms, margin/2=1ms) = 1ms.
		// Direct (105ms) must not release the relay (100ms), avoiding a release->repin loop.
		cmTight := &connectionManager{l: l}
		cmTight.pathProbeMargin.Store(int64(2 * time.Millisecond))
		cmTight.pathProbeSpread.Store(15)

		hi := probePeer(t, "172.1.1.9", "172.1.1.2")
		hi.pinRelay(relay)
		for range 4 {
			cmTight.judgePathProbe(hi, round(105*time.Millisecond, 100*time.Millisecond, true, true))
		}
		assert.Equal(t, relay, hi.PinnedRelay(), "relay beating direct by > margin must stay pinned")
	})
}

func TestJudgePathProbe_FailoverPrefersDirectWithinMargin(t *testing.T) {
	relayA := netip.MustParseAddr("172.1.1.2")
	relayB := netip.MustParseAddr("172.1.1.3")
	ms := time.Millisecond

	tests := []struct {
		name       string
		startPin   netip.Addr
		startUp    uint8
		legs       []probeLeg
		wantPin    netip.Addr
		wantUplink uint8
	}{
		{
			name:    "dead direct u1 prefers healthy direct u0 within margin over marginally faster relay",
			startUp: 1,
			legs: []probeLeg{
				{uplink: 0, rtt: 2700 * time.Microsecond, got: true},
				{uplink: 1, got: false},
				{relay: relayA, rtt: 2300 * time.Microsecond, got: true},
			},
			wantPin:    netip.Addr{},
			wantUplink: 0,
		},
		{
			name:    "dead direct u1 still picks relay when direct u0 exceeds margin",
			startUp: 1,
			legs: []probeLeg{
				{uplink: 0, rtt: 30 * ms, got: true},
				{uplink: 1, got: false},
				{relay: relayA, rtt: 2300 * time.Microsecond, got: true},
			},
			wantPin:    relayA,
			wantUplink: 1,
		},
		{
			name:     "dead pinned relay prefers healthy direct u0 within margin over alternate relay",
			startPin: relayA,
			startUp:  1,
			legs: []probeLeg{
				{uplink: 0, rtt: 5 * ms, got: true},
				{uplink: 1, rtt: 8 * ms, got: true},
				{relay: relayA, got: false},
				{relay: relayB, rtt: 2300 * time.Microsecond, got: true},
			},
			wantPin:    netip.Addr{},
			wantUplink: 0,
		},
		{
			name:    "live active direct u1 preserves normal margin comparison against faster relay",
			startUp: 1,
			legs: []probeLeg{
				{uplink: 0, rtt: 2700 * time.Microsecond, got: true},
				{uplink: 1, rtt: 25 * ms, got: true},
				{relay: relayA, rtt: 2300 * time.Microsecond, got: true},
			},
			wantPin:    relayA,
			wantUplink: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cm := &connectionManager{l: test.NewLogger()}
			cm.pathProbeMargin.Store(int64(10 * ms))
			cm.pathProbeSpread.Store(15)

			hi := probePeer(t, "172.1.1.9", relayA.String(), relayB.String())
			hi.SetRemoteVia(hi.GetRemote(), tc.startUp)
			if tc.startPin.IsValid() {
				hi.pinRelay(tc.startPin)
			}

			cm.judgePathProbe(hi, &pathProbeState{
				round:   1,
				started: time.Unix(1000, 0),
				legs:    tc.legs,
			})

			assert.Equal(t, tc.wantPin, hi.PinnedRelay())
			_, gotUp := hi.GetRemoteVia()
			assert.Equal(t, tc.wantUplink, gotUp)
		})
	}
}

func TestPathProbe_StalePreDropRoundDoesNotSuppressEmergencyProbe(t *testing.T) {
	l := test.NewLogger()
	initR, _ := runTestHandshake(t)
	ci, err := newConnectionStateFromResult(initR)
	require.NoError(t, err)

	t.Run("stale routine round keeping silent path falls through to fresh emergency probe", func(t *testing.T) {
		c0, c1 := &writeRecConn{}, &writeRecConn{}
		hm := newHostMap(l)
		f := &Interface{l: l, hostMap: hm, writers: []udp.Conn{c0}, uplinks: []UplinkConn{{Conn: c0}, {Conn: c1}}}
		cm := &connectionManager{l: l, hostMap: hm, intf: f}
		f.connectionManager = cm
		cm.pathProbeInterval.Store(int64(2 * time.Minute))
		cm.pathProbeMargin.Store(int64(10 * time.Millisecond))

		hi := probePeer(t, "172.1.1.9")
		hi.ConnectionState = ci
		hi.SetRemoteVia(hi.GetRemote(), 1)
		t0 := time.Unix(2000, 0)
		hi.lastProbeAt = t0

		// Routine probe started before u1 died; u1 already answered before dropping.
		hi.startPathProbe(10, t0, nil, 2)
		hi.notePathProbeReply(pathProbePayload(10, 1), t0.Add(2*time.Millisecond))

		// Tunnel goes silent at t0+1s: takeSilentPathProbe consumes stale round 10
		// (winner = u1, no switch), so maybePathProbe must open fresh emergency probe.
		open := cm.maybePathProbe(hi, make([]byte, 12), make([]byte, 0, mtu), t0.Add(time.Second), true)
		assert.True(t, open, "must open a fresh emergency probe when stale round kept silent path")
		require.NotNil(t, hi.probe)
		assert.NotEqual(t, uint64(10), hi.probe.round)
		assert.Len(t, c0.to, 1)
		assert.Len(t, c1.to, 1)
	})

	t.Run("in-flight round that switches path does not start extra emergency probe", func(t *testing.T) {
		c0, c1 := &writeRecConn{}, &writeRecConn{}
		hm := newHostMap(l)
		f := &Interface{l: l, hostMap: hm, writers: []udp.Conn{c0}, uplinks: []UplinkConn{{Conn: c0}, {Conn: c1}}}
		cm := &connectionManager{l: l, hostMap: hm, intf: f}
		f.connectionManager = cm
		cm.pathProbeInterval.Store(int64(2 * time.Minute))
		cm.pathProbeMargin.Store(int64(10 * time.Millisecond))

		hi := probePeer(t, "172.1.1.9")
		hi.ConnectionState = ci
		hi.SetRemoteVia(hi.GetRemote(), 1)
		t0 := time.Unix(2000, 0)
		hi.lastProbeAt = t0

		// u0 answered while active u1 is silent -> takeSilentPathProbe switches to u0.
		hi.startPathProbe(20, t0, nil, 2)
		hi.notePathProbeReply(pathProbePayload(20, 0), t0.Add(3*time.Millisecond))

		open := cm.maybePathProbe(hi, make([]byte, 12), make([]byte, 0, mtu), t0.Add(time.Second), true)
		assert.False(t, open, "path already switched; no new emergency probe needed")
		assert.Nil(t, hi.probe)
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(0), up)
	})
}

func Test_PathProbe_IsActiveProbeReplyPath(t *testing.T) {
	remoteA := netip.MustParseAddrPort("198.51.100.10:4242")
	remoteB := netip.MustParseAddrPort("198.51.100.99:4242")
	relayA := netip.MustParseAddr("172.1.1.2")
	relayB := netip.MustParseAddr("172.1.1.3")
	relayHIA := &HostInfo{vpnAddrs: []netip.Addr{relayA}}
	relayHIB := &HostInfo{vpnAddrs: []netip.Addr{relayB}}

	cases := []struct {
		name      string
		remote    netip.AddrPort
		uplink    uint8
		pinned    netip.Addr
		via       ViaSender
		wantMatch bool
	}{
		{
			name:      "unpinned direct matching remote and uplink",
			remote:    remoteA,
			uplink:    1,
			via:       ViaSender{UdpAddr: remoteA, Uplink: 1},
			wantMatch: true,
		},
		{
			name:      "unpinned direct wrong remote IP on same uplink rejected",
			remote:    remoteA,
			uplink:    1,
			via:       ViaSender{UdpAddr: remoteB, Uplink: 1},
			wantMatch: false,
		},
		{
			name:      "unpinned direct wrong uplink on same remote rejected",
			remote:    remoteA,
			uplink:    1,
			via:       ViaSender{UdpAddr: remoteA, Uplink: 0},
			wantMatch: false,
		},
		{
			name:      "unpinned direct with invalid tunnel remote rejected",
			via:       ViaSender{UdpAddr: remoteA, Uplink: 0},
			wantMatch: false,
		},
		{
			name:      "pinned relay matching relayHI accepted",
			remote:    remoteA,
			pinned:    relayA,
			via:       ViaSender{IsRelayed: true, relayHI: relayHIA},
			wantMatch: true,
		},
		{
			name:      "pinned relay mismatched relayHI rejected",
			remote:    remoteA,
			pinned:    relayA,
			via:       ViaSender{IsRelayed: true, relayHI: relayHIB},
			wantMatch: false,
		},
		{
			name:      "pinned relay rejects direct reply",
			remote:    remoteA,
			uplink:    1,
			pinned:    relayA,
			via:       ViaSender{UdpAddr: remoteA, Uplink: 1},
			wantMatch: false,
		},
		{
			name:      "unpinned relay-only tunnel accepts relayed reply",
			via:       ViaSender{IsRelayed: true, relayHI: relayHIA},
			wantMatch: true,
		},
		{
			name:      "unpinned tunnel with direct remote rejects relayed reply",
			remote:    remoteA,
			via:       ViaSender{IsRelayed: true, relayHI: relayHIA},
			wantMatch: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hi := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("172.1.1.9")}}
			if tc.remote.IsValid() {
				hi.SetRemoteVia(tc.remote, tc.uplink)
			}
			if tc.pinned.IsValid() {
				hi.pinRelay(tc.pinned)
			}
			assert.Equal(t, tc.wantMatch, isActiveProbeReplyPath(hi, tc.via))
		})
	}
}

func TestJudgePathProbe_MultiUplinkLighthousePrefersSecondaryUplinks(t *testing.T) {
	now := time.Now()
	peer := netip.MustParseAddr("172.1.1.9")
	relay := netip.MustParseAddr("172.1.1.2")

	newLHCM := func() *connectionManager {
		l := test.NewLogger()
		lh := newTestLighthouse()
		lh.amLighthouse = true
		ups := make([]UplinkConn, 4)
		for i := range ups {
			ups[i] = UplinkConn{Name: "u", Conn: &udp.NoopConn{}}
		}
		cm := &connectionManager{
			l: l,
			intf: &Interface{
				l:          l,
				lightHouse: lh,
				uplinks:    ups,
			},
		}
		cm.pathProbeMargin.Store(int64(10 * time.Millisecond))
		return cm
	}

	t.Run("migrates off u0 onto u1..u3 even when u0 and relay are slightly faster", func(t *testing.T) {
		cm := newLHCM()
		hi := probePeer(t, peer.String(), relay.String())
		hi.SetRemoteVia(netip.MustParseAddrPort("198.51.100.9:4242"), 0)

		round := &pathProbeState{
			started: now,
			legs: []probeLeg{
				{uplink: 0, rtt: 8 * time.Millisecond, got: true},
				{uplink: 1, rtt: 11 * time.Millisecond, got: true},
				{uplink: 2, rtt: 10 * time.Millisecond, got: true},
				{uplink: 3, rtt: 12 * time.Millisecond, got: true},
				{relay: relay, rtt: 9 * time.Millisecond, got: true},
			},
		}
		cm.judgePathProbe(hi, round)
		assert.False(t, hi.PinnedRelay().IsValid(), "should stay direct, not pin marginally faster relay")
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(2), up, "should migrate from u0 to fastest healthy secondary uplink u2")

		// Subsequent round where u0 is still faster must NOT move back onto u0.
		cm.judgePathProbe(hi, round)
		_, up = hi.GetRemoteVia()
		assert.Equal(t, uint8(2), up, "must stay on u2 without flapping back to u0")
	})

	t.Run("symmetric NAT peer stays on u0 when u1..u3 get no reply", func(t *testing.T) {
		cm := newLHCM()
		hi := probePeer(t, peer.String())
		hi.SetRemoteVia(netip.MustParseAddrPort("198.51.100.9:4242"), 0)

		round := &pathProbeState{
			started: now,
			legs: []probeLeg{
				{uplink: 0, rtt: 10 * time.Millisecond, got: true},
				{uplink: 1, got: false},
				{uplink: 2, got: false},
				{uplink: 3, got: false},
			},
		}
		cm.judgePathProbe(hi, round)
		assert.False(t, hi.PinnedRelay().IsValid())
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(0), up, "u0 remains active fallback when u1..u3 get no reply")
	})
}

func TestConnectionManager_MultiUplinkLighthouseEarlyProbeMigration(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(`
timers:
  connection_alive_interval: 5
  pending_deletion_interval: 10
  path_probe_interval: 30s
  path_probe_margin: 10ms
`))
	hm := newHostMap(l)
	cm, err := newConnectionManagerFromConfig(l, c, hm, nil)
	require.NoError(t, err)

	lh := newTestLighthouse()
	lh.amLighthouse = true
	noRelays := []netip.Addr{}
	lh.relaysForMe.Store(&noRelays)
	conns := make([]*recordingConn, 4)
	ups := make([]UplinkConn, 4)
	for i := range ups {
		conns[i] = &recordingConn{}
		ups[i] = UplinkConn{Name: "u", Conn: conns[i]}
	}
	intf := &Interface{
		l:                 l,
		hostMap:           hm,
		lightHouse:        lh,
		connectionManager: cm,
		writers:           []udp.Conn{conns[0]},
		uplinks:           ups,
		messageMetrics:    newMessageMetricsOnlyRecvError(),
	}
	cm.intf = intf

	initR, _ := runTestHandshake(t)
	ciInit, err := newConnectionStateFromResult(initR)
	require.NoError(t, err)

	peer := netip.MustParseAddr("172.1.1.25")
	hi := &HostInfo{
		vpnAddrs:        []netip.Addr{peer},
		localIndexId:    42,
		remoteIndexId:   77,
		ConnectionState: ciInit,
	}
	hi.SetRemoteVia(netip.MustParseAddrPort("198.51.100.25:55555"), 0)

	hm.Lock()
	hm.unlockedAddHostInfo(hi, intf)
	hm.Unlock()

	now := time.Now()
	nb := make([]byte, 12)
	out := make([]byte, mtu)
	// First tick anchors the wheel clock.
	cm.runEarlyProbes(nb, out, now)
	assert.False(t, hi.hasInFlightProbe())

	// Advance past lighthouseInitialProbeDelay (1s) — well before checkInterval (5s).
	for range 3 {
		now = now.Add(500 * time.Millisecond)
		cm.runEarlyProbes(nb, out, now)
	}
	require.True(t, hi.hasInFlightProbe(), "early probe must open ~1s after tunnel added on u0")

	// Simulate all 4 uplinks replying to the probe round.
	hi.probeMu.Lock()
	round := hi.probe.round
	hi.probeMu.Unlock()
	hi.notePathProbeReply(pathProbePayload(round, 0), now.Add(8*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(round, 1), now.Add(10*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(round, 2), now.Add(9*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(round, 3), now.Add(12*time.Millisecond))

	// Advance 1s so early judge runs and migrates tunnel off u0 onto u2.
	for range 2 {
		now = now.Add(500 * time.Millisecond)
		cm.runEarlyProbes(nb, out, now)
	}
	_, up := hi.GetRemoteVia()
	assert.Equal(t, uint8(2), up, "tunnel must migrate off u0 to u2 via early probe before checkInterval")
	assert.NotEmpty(t, conns[2].writes, "notifyUplinkMove should transmit on new uplink u2")
}

func Test_ConnectionManager_JudgePathProbe_PreferredUplink(t *testing.T) {
	ms := time.Millisecond
	relay := netip.MustParseAddr("172.1.1.2")
	peerVPN := netip.MustParseAddr("192.168.110.11")
	remoteAddr := netip.MustParseAddrPort("10.1.1.5:4242")

	newSetup := func(bulkGate, amLH bool, yamlCfg string) (*connectionManager, *HostInfo, *bytes.Buffer) {
		var logs bytes.Buffer
		l := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c := config.NewC(l)
		require.NoError(t, c.LoadString(yamlCfg))
		var lh *LightHouse
		if amLH {
			lh = newTestLighthouse()
			lh.amLighthouse = true
		}
		f := &Interface{
			l:          l,
			lightHouse: lh,
			uplinks:    []UplinkConn{{Name: "wan1"}, {Name: "wan2"}},
		}
		cm := &connectionManager{l: l, intf: f}
		cm.pathProbeMargin.Store(int64(10 * ms))
		cm.pathProbeInterval.Store(int64(30 * time.Second))
		cm.bulkProbeGate.Store(bulkGate)
		cm.reloadPreferredUplinks(c, true)

		hi := &HostInfo{vpnAddrs: []netip.Addr{peerVPN}}
		hi.remote.Store(&remoteVia{addr: remoteAddr, uplink: 0})
		hi.relayState.InsertRelayTo(relay)
		return cm, hi, &logs
	}

	defaultYAML := `listen:
  preferred_uplinks:
    wan2:
      - 192.168.110.11
`

	makeRound := func(up0RTT, up1RTT, relayRTT time.Duration) *pathProbeState {
		return &pathProbeState{
			round:   1,
			started: time.Now(),
			legs: []probeLeg{
				{uplink: 0, rtt: up0RTT, got: up0RTT > 0},
				{uplink: 1, rtt: up1RTT, got: up1RTT > 0},
				{relay: relay, rtt: relayRTT, got: relayRTT > 0},
			},
		}
	}

	t.Run("preferred uplink beats faster non-preferred uplink and relay after clean rounds", func(t *testing.T) {
		cm, hi, logs := newSetup(false, false, defaultYAML)
		// Starts on uplink 0 (wan1, 6ms). Preferred uplink 1 (wan2) is 20ms, relay is 10ms.
		for range pathProbeRounds - 1 {
			cm.judgePathProbe(hi, makeRound(6*ms, 20*ms, 10*ms))
			_, up := hi.GetRemoteVia()
			assert.Equal(t, uint8(0), up, "must wait for %d clean rounds before switching from healthy wan1", pathProbeRounds)
		}
		cm.judgePathProbe(hi, makeRound(6*ms, 20*ms, 10*ms))
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(1), up, "preferred wan2 (20ms) must win over faster wan1 (6ms) and relay (10ms)")
		assert.False(t, hi.PinnedRelay().IsValid())
		assert.Contains(t, logs.String(), `reason="preferred uplink"`)
	})

	t.Run("already on preferred uplink stays put despite faster wan1 and relay", func(t *testing.T) {
		cm, hi, logs := newSetup(false, false, defaultYAML)
		hi.remote.Store(&remoteVia{addr: remoteAddr, uplink: 1})
		for range 5 {
			cm.judgePathProbe(hi, makeRound(6*ms, 20*ms, 5*ms))
		}
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(1), up)
		assert.False(t, hi.PinnedRelay().IsValid())
		assert.NotContains(t, logs.String(), "Path probe moved the peer")
		assert.NotContains(t, logs.String(), "Path probe pinned a faster relay")
	})

	t.Run("failover when preferred uplink stops answering falls back to wan1", func(t *testing.T) {
		cm, hi, logs := newSetup(false, false, defaultYAML)
		hi.remote.Store(&remoteVia{addr: remoteAddr, uplink: 1})

		cm.judgePathProbe(hi, makeRound(6*ms, 0, 30*ms))
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(0), up, "must fail over to wan1 when wan2 stops answering")
		assert.Contains(t, logs.String(), `reason="path in use stopped answering"`)
	})

	t.Run("failover under bulk_probe_gate when preferred uplink is bulkBlocked", func(t *testing.T) {
		cm, hi, logs := newSetup(true, false, defaultYAML)
		hi.remote.Store(&remoteVia{addr: remoteAddr, uplink: 1})
		now := time.Now()
		hi.probeMu.Lock()
		hi.bulkStats = map[pathKey]bulkResult{
			{uplink: 1}: {At: now, SentPackets: 30, RecvPackets: 14, State: "cut"},
		}
		hi.probeMu.Unlock()

		cm.judgePathProbe(hi, makeRound(6*ms, 20*ms, 30*ms))
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(0), up, "must fail over to wan1 when preferred wan2 fails 32KB bulk check")
		assert.Contains(t, logs.String(), `reason="path in use failed 32KB bulk check"`)
	})

	t.Run("recovery waits for clean rounds and bulk check then switches back despite higher RTT", func(t *testing.T) {
		cm, hi, logs := newSetup(true, false, defaultYAML)
		hi.remote.Store(&remoteVia{addr: remoteAddr, uplink: 1})

		// First, fail over because wan2 stopped answering.
		cm.judgePathProbe(hi, makeRound(6*ms, 0, 30*ms))
		_, up := hi.GetRemoteVia()
		require.Equal(t, uint8(0), up)

		// Now wan2 recovers (20ms vs wan1 6ms): first 2 clean rounds must stay on wan1.
		for range pathProbeRounds - 1 {
			cm.judgePathProbe(hi, makeRound(6*ms, 20*ms, 30*ms))
			_, up = hi.GetRemoteVia()
			assert.Equal(t, uint8(0), up, "must wait for %d consecutive clean rounds before returning to wan2", pathProbeRounds)
		}

		// 3rd clean round passes pathCleanForReturn, but bulk_probe_gate holds until 32KB check passes.
		cm.judgePathProbe(hi, makeRound(6*ms, 20*ms, 30*ms))
		_, up = hi.GetRemoteVia()
		assert.Equal(t, uint8(0), up, "bulk_probe_gate must hold promotion until wan2 passes 32KB check")
		assert.Contains(t, logs.String(), "Path probe holding direct promotion pending 32KB bulk check")
		assert.Contains(t, logs.String(), "uplink=1")

		// Once wan2 passes the 32KB bulk check, the next round switches back to wan2 despite 20ms > 6ms.
		hi.probeMu.Lock()
		hi.bulkStats = map[pathKey]bulkResult{
			{uplink: 1}: {At: time.Now(), SentPackets: 30, RecvPackets: 30, State: "ok"},
		}
		hi.probeMu.Unlock()

		cm.judgePathProbe(hi, makeRound(6*ms, 20*ms, 30*ms))
		_, up = hi.GetRemoteVia()
		assert.Equal(t, uint8(1), up, "must return to preferred wan2 despite higher RTT once clean and bulk-verified")
		assert.Contains(t, logs.String(), `reason="preferred uplink"`)
	})

	t.Run("failover onto preferred wan2 when wan1 dies preserves stopped answering reason", func(t *testing.T) {
		cm, hi, logs := newSetup(false, false, defaultYAML)
		// Starts on wan1 (0), and wan1 stops answering while preferred wan2 answers.
		cm.judgePathProbe(hi, makeRound(0, 20*ms, 10*ms))
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(1), up, "must fail over onto wan2 immediately when wan1 stops answering")
		assert.False(t, hi.PinnedRelay().IsValid())
		assert.Contains(t, logs.String(), `reason="path in use stopped answering"`)
	})

	t.Run("multi-uplink lighthouse respects explicit preference for wan1 (u0)", func(t *testing.T) {
		preferWan1YAML := `listen:
  preferred_uplinks:
    wan1:
      - 192.168.110.11
`
		cm, hi, logs := newSetup(false, true, preferWan1YAML)
		// Needs migration is false when already on preferred u0, even on a multi-uplink lighthouse.
		assert.False(t, cm.needsPrimaryMigration(hi))

		// Staying on u0 when u0 and u1 are both live must NOT migrate off u0.
		cm.judgePathProbe(hi, makeRound(20*ms, 6*ms, 10*ms))
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(0), up, "multi-uplink LH must honor explicit preference for wan1 (u0)")
		assert.NotContains(t, logs.String(), "Path probe moved the peer")

		// When started on u1, peer migrates onto preferred u0 after clean rounds.
		hi.remote.Store(&remoteVia{addr: remoteAddr, uplink: 1})
		assert.True(t, cm.needsPrimaryMigration(hi))
		for range pathProbeRounds {
			cm.judgePathProbe(hi, makeRound(20*ms, 6*ms, 10*ms))
		}
		_, up = hi.GetRemoteVia()
		assert.Equal(t, uint8(0), up, "multi-uplink LH must move to preferred u0 after clean rounds")
		assert.Contains(t, logs.String(), `reason="preferred uplink"`)
	})
}

func Test_SuppressRelayedProbeForPreferred(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	preferredPeer := netip.MustParseAddr("192.168.110.11")
	nonPreferredPeer := netip.MustParseAddr("192.168.110.99")
	remoteAddr := netip.MustParseAddrPort("178.64.108.248:39632")
	relayRemote := netip.MustParseAddrPort("198.51.100.2:4242")

	yamlCfg := `listen:
  preferred_uplinks:
    wan2:
      - 192.168.110.11
`

	newSetup := func() (*Interface, *HostInfo) {
		l := test.NewLogger()
		c := config.NewC(l)
		require.NoError(t, c.LoadString(yamlCfg))
		conn0 := &writeRecConn{}
		conn1 := &writeRecConn{}
		f := &Interface{
			l:       l,
			writers: []udp.Conn{conn0},
			uplinks: []UplinkConn{{Name: "wan1", Conn: conn0}, {Name: "wan2", Conn: conn1}},
		}
		cm := &connectionManager{l: l, intf: f}
		cm.pathProbeInterval.Store(int64(30 * time.Second))
		cm.reloadPreferredUplinks(c, true)
		f.connectionManager = cm

		hi := &HostInfo{
			localIndexId: 42,
			vpnAddrs:     []netip.Addr{preferredPeer},
		}
		hi.remote.Store(&remoteVia{addr: remoteAddr, uplink: 1})
		return f, hi
	}

	t.Run("non-preferred peer is never suppressed", func(t *testing.T) {
		f, hi := newSetup()
		hi.vpnAddrs = []netip.Addr{nonPreferredPeer}
		hi.noteDirectRx(1, time.Now())
		assert.False(t, f.suppressRelayedProbeForPreferred(hi))
	})

	t.Run("preferred peer still on uplink 0 is not suppressed", func(t *testing.T) {
		f, hi := newSetup()
		hi.remote.Store(&remoteVia{addr: remoteAddr, uplink: 0})
		hi.noteDirectRx(0, time.Now())
		hi.noteDirectRx(1, time.Now())
		assert.False(t, f.suppressRelayedProbeForPreferred(hi))
	})

	t.Run("preferred peer on preferred uplink with no direct rx yet is not suppressed", func(t *testing.T) {
		f, hi := newSetup()
		assert.False(t, f.suppressRelayedProbeForPreferred(hi))
	})

	t.Run("preferred peer healthy on preferred uplink with fresh direct rx is suppressed", func(t *testing.T) {
		f, hi := newSetup()
		hi.noteDirectRx(1, time.Now())
		assert.True(t, f.suppressRelayedProbeForPreferred(hi))
	})

	t.Run("pendingDeletion unblocks relayed probes for failover", func(t *testing.T) {
		f, hi := newSetup()
		hi.noteDirectRx(1, time.Now())
		require.True(t, f.suppressRelayedProbeForPreferred(hi))
		hi.setPendingDeletion(true)
		assert.False(t, f.suppressRelayedProbeForPreferred(hi))
	})

	t.Run("bulkBlocked on preferred uplink unblocks relayed probes", func(t *testing.T) {
		f, hi := newSetup()
		now := time.Now()
		hi.noteDirectRx(1, now)
		require.True(t, f.suppressRelayedProbeForPreferred(hi))
		hi.probeMu.Lock()
		hi.bulkStats = map[pathKey]bulkResult{
			{uplink: 1}: {At: now, SentPackets: 30, RecvPackets: 10, State: "cut"},
		}
		hi.probeMu.Unlock()
		assert.False(t, f.suppressRelayedProbeForPreferred(hi))
	})

	t.Run("stale direct rx (> pathProbeInterval + 30s) unblocks relayed probes", func(t *testing.T) {
		f, hi := newSetup()
		hi.noteDirectRx(1, time.Now().Add(-65*time.Second))
		assert.False(t, f.suppressRelayedProbeForPreferred(hi))
	})

	t.Run("pinned relay unblocks relayed probes", func(t *testing.T) {
		f, hi := newSetup()
		hi.noteDirectRx(1, time.Now())
		require.True(t, f.suppressRelayedProbeForPreferred(hi))
		hi.pinRelay(relay)
		assert.False(t, f.suppressRelayedProbeForPreferred(hi))
	})

	t.Run("answerTestRequest suppresses only relayed 16-byte path probes, never keepalives, bulk probes, or direct probes", func(t *testing.T) {
		initR, respR := runTestHandshake(t)
		ciPeerTx, err := newConnectionStateFromResult(initR)
		require.NoError(t, err)
		ciRelayTx, err := newConnectionStateFromResult(respR)
		require.NoError(t, err)

		l := test.NewLogger()
		c := config.NewC(l)
		require.NoError(t, c.LoadString(yamlCfg))
		conn0 := &writeRecConn{}
		conn1 := &writeRecConn{}
		f := &Interface{
			l:       l,
			writers: []udp.Conn{conn0},
			uplinks: []UplinkConn{{Name: "wan1", Conn: conn0}, {Name: "wan2", Conn: conn1}},
		}
		cm := &connectionManager{l: l, intf: f}
		cm.pathProbeInterval.Store(int64(30 * time.Second))
		cm.reloadPreferredUplinks(c, true)
		f.connectionManager = cm

		relayHI := &HostInfo{
			vpnAddrs:        []netip.Addr{relay},
			ConnectionState: ciRelayTx,
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		relayHI.SetRemoteVia(relayRemote, 0)
		termRelay := &Relay{Type: TerminalType, State: Established, LocalIndex: 501, RemoteIndex: 601, PeerAddr: preferredPeer}
		relayHI.relayState.InsertRelay(preferredPeer, termRelay.LocalIndex, termRelay)

		hi := &HostInfo{
			localIndexId:    42,
			remoteIndexId:   43,
			vpnAddrs:        []netip.Addr{preferredPeer},
			ConnectionState: ciPeerTx,
		}
		hi.SetRemoteVia(remoteAddr, 1)
		hi.markOut(0)
		hi.noteDirectRx(1, time.Now())

		reqHdr := header.H{Type: header.Test, Subtype: header.TestRequest}
		relayedVia := ViaSender{UdpAddr: relayRemote, relayHI: relayHI, relay: termRelay, IsRelayed: true}

		// 1. Relayed 16-byte path probe is suppressed.
		f.answerTestRequest(hi, relayedVia, &reqHdr, pathProbePayload(1, 0), make([]byte, 12), make([]byte, 0, mtu))
		assert.Empty(t, conn0.to)
		assert.Empty(t, conn1.to)

		// 2. Relayed empty keepalive is NOT suppressed.
		f.answerTestRequest(hi, relayedVia, &reqHdr, []byte{}, make([]byte, 12), make([]byte, 0, mtu))
		assert.Len(t, conn1.to, 1)
		assert.Equal(t, remoteAddr, conn1.to[0])

		// 3. Relayed bulk probe ("BPRB") is NOT suppressed.
		bulkPayload := make([]byte, bulkProbePacketBytes)
		copy(bulkPayload, bulkProbeMagic[:])
		f.answerTestRequest(hi, relayedVia, &reqHdr, bulkPayload, make([]byte, 12), make([]byte, 0, mtu))
		assert.Len(t, conn1.to, 2)

		// 4. Direct 16-byte path probe on wan2 is NOT suppressed.
		directVia := ViaSender{UdpAddr: remoteAddr, Uplink: 1}
		f.answerTestRequest(hi, directVia, &reqHdr, pathProbePayload(1, 0), make([]byte, 12), make([]byte, 0, mtu))
		assert.Len(t, conn1.to, 3)
	})

	t.Run("readOutsidePackets records lastDirectRx only for direct authenticated packets", func(t *testing.T) {
		initR, respR := runTestHandshake(t)
		ciInit, err := newConnectionStateFromResult(initR)
		require.NoError(t, err)
		ciResp, err := newConnectionStateFromResult(respR)
		require.NoError(t, err)

		l := test.NewLogger()
		hm := newHostMap(l)
		conn0 := &writeRecConn{}
		conn1 := &writeRecConn{}
		f := &Interface{
			l:                  l,
			hostMap:            hm,
			writers:            []udp.Conn{conn0},
			uplinks:            []UplinkConn{{Name: "wan1", Conn: conn0}, {Name: "wan2", Conn: conn1}},
			myVpnNetworksTable: new(bart.Lite),
			messageMetrics:     newMessageMetricsOnlyRecvError(),
		}
		f.connectionManager = &connectionManager{l: l, intf: f, hostMap: hm}

		hi := &HostInfo{
			localIndexId:    88,
			remoteIndexId:   89,
			vpnAddrs:        []netip.Addr{preferredPeer},
			ConnectionState: ciResp,
		}
		hi.SetRemotes(NewRemoteList([]netip.Addr{preferredPeer}, nil))
		hi.SetRemoteVia(remoteAddr, 1)
		hm.Indexes[hi.localIndexId] = hi
		hm.Hosts[preferredPeer] = hi

		rxc := &rxContext{
			h:            &header.H{},
			nb:           make([]byte, 12),
			scratch:      make([]byte, mtu),
			hostmapCache: map[uint32]*HostInfo{},
		}

		// Relayed TestReply must NOT populate lastDirectRx[1].
		c1, ok := ciInit.NextMessageCounter()
		require.True(t, ok)
		relayedPkt := header.Encode(make([]byte, 0, mtu), header.Version, header.Test, header.TestReply, hi.localIndexId, c1)
		relayedPkt, err = ciInit.eKey.EncryptDanger(relayedPkt, relayedPkt, pathProbePayload(1, 0), c1, make([]byte, 12))
		require.NoError(t, err)
		f.readOutsidePackets(ViaSender{UdpAddr: relayRemote, Uplink: 1, IsRelayed: true}, relayedPkt, rxc)
		assert.True(t, hi.lastDirectRxAt(1).IsZero(), "relayed packet must not update lastDirectRx")

		// Direct TestRequest on uplink 1 MUST populate lastDirectRx[1] (even though skipRoam is true).
		c2, ok := ciInit.NextMessageCounter()
		require.True(t, ok)
		directProbe := header.Encode(make([]byte, 0, mtu), header.Version, header.Test, header.TestRequest, hi.localIndexId, c2)
		directProbe, err = ciInit.eKey.EncryptDanger(directProbe, directProbe, pathProbePayload(2, 1), c2, make([]byte, 12))
		require.NoError(t, err)
		f.readOutsidePackets(ViaSender{UdpAddr: remoteAddr, Uplink: 1}, directProbe, rxc)
		assert.False(t, hi.lastDirectRxAt(1).IsZero(), "direct TestRequest must update lastDirectRx")
		assert.True(t, hi.lastDirectRxAt(0).IsZero(), "uplink 0 must remain untouched")
	})
}
