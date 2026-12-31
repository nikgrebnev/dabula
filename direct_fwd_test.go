package nebula

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

type spyUnderlayDialer struct {
	rebinds atomic.Int64
	closes  atomic.Int64
}

func (s *spyUnderlayDialer) DialControl(_, _ string, _ syscall.RawConn) error { return nil }
func (s *spyUnderlayDialer) NotifyRebind()                                    { s.rebinds.Add(1) }
func (s *spyUnderlayDialer) Close() error                                     { s.closes.Add(1); return nil }

func TestDirectForwarderLifecycleAndMetrics(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	// Verify nil SendReply is rejected cleanly.
	_, err := NewDirectForwarder(DirectForwarderOptions{
		Logger: test.NewLogger(),
	})
	require.Error(t, err)

	df, err := NewDirectForwarder(DirectForwarderOptions{
		Logger:         test.NewLogger(),
		VPNNetworks:    []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("fd42::/48")},
		FallbackMTU:    1380,
		MaxTCPConns:    128,
		MaxUDPSessions: 128,
		MaxInFlight:    64,
		ChannelSize:    256,
		MetricsPrefix:  "directfwd.",
		SendReply:      func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	require.NotNil(t, df.nat)

	assert.True(t, df.nat.direct)
	assert.True(t, df.nat.disableClientStats)
	assert.Equal(t, uint32(1380), df.nat.linkEP.MTU())
	assert.NotNil(t, metrics.DefaultRegistry.Get("directfwd.rx.packets"))
	assert.NotNil(t, metrics.DefaultRegistry.Get("directfwd.tx.packets"))

	// Attach a spy underlayDialer to verify NotifyRebind + idempotent Close.
	spy := &spyUnderlayDialer{}
	df.underlayDialer = spy

	oldCtx := df.nat.currentSessionContext()
	df.NotifyRebind()
	assert.Equal(t, int64(1), spy.rebinds.Load())
	require.Error(t, oldCtx.Err())
	require.NoError(t, df.nat.currentSessionContext().Err())

	// Register two synthetic sessions and verify AbortPrefixes only aborts matching destinations.
	var abortedA, abortedB atomic.Bool
	sessCtx := df.nat.currentSessionContext()
	idA, okA := df.nat.registerSession(sessCtx, netip.MustParseAddr("198.51.100.10"), func(abort bool) {
		if abort {
			abortedA.Store(true)
		}
	})
	require.True(t, okA)
	idB, okB := df.nat.registerSession(sessCtx, netip.MustParseAddr("8.8.8.8"), func(abort bool) {
		if abort {
			abortedB.Store(true)
		}
	})
	require.True(t, okB)
	defer df.nat.unregisterSession(idA)
	defer df.nat.unregisterSession(idB)

	df.AbortPrefixes([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	assert.True(t, abortedA.Load())
	assert.False(t, abortedB.Load())

	// Inject a raw IPv4 packet and verify HandlePacket routes through exitNat.
	beforeRx := df.nat.rxPackets.Load()
	pkt := buildIPv4(netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("8.8.4.4"), udpDatagram)
	df.HandlePacket(pkt)
	assert.Equal(t, beforeRx+1, df.nat.rxPackets.Load())

	// Idempotent Close stops netstack once and closes underlayDialer once.
	require.NoError(t, df.Close())
	require.NoError(t, df.Close())
	assert.Equal(t, int64(1), spy.closes.Load())

	df.nat.closeMu.RLock()
	closing := df.nat.closing
	df.nat.closeMu.RUnlock()
	assert.True(t, closing)

	// Nil-safe methods must not panic.
	var nilDF *DirectForwarder
	nilDF.HandlePacket(pkt)
	nilDF.NotifyRebind()
	nilDF.AbortMatching(func(netip.Addr) bool { return true })
	nilDF.AbortPrefixes([]netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")})
	require.NoError(t, nilDF.Close())
}

func TestInsideConsumeDirectRoute(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	newDirectIface := func(sendReject bool) (*Interface, *capturingTun) {
		ec, err := newExitClient(exitClientOptions{
			Logger: test.NewLogger(),
			Config: ExitClientConfig{
				DefaultAction:         "direct",
				DefaultActionExplicit: true,
			},
			Now:      time.Now,
			MapNodes: func(time.Time) []exitNatMapNode { return nil },
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = ec.Close() })

		tunQ := &capturingTun{}
		f := &Interface{
			l:                     test.NewLogger(),
			inside:                &fakeDevice{},
			exitClient:            ec,
			myVpnAddrsTable:       &bart.Lite{},
			myBroadcastAddrsTable: &bart.Lite{},
			myVpnNetworksTable:    &bart.Lite{},
			firewall:              &Firewall{OutboundSendReject: sendReject},
			queues:                []tio.Queue{tunQ},
		}
		return f, tunQ
	}

	t.Run("dispatches to directFwd when configured", func(t *testing.T) {
		f, tunQ := newDirectIface(true)
		df, err := NewDirectForwarder(DirectForwarderOptions{
			Logger:         test.NewLogger(),
			VPNNetworks:    []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")},
			FallbackMTU:    1380,
			DisableMetrics: true,
			SendReply:      func(netip.Addr, []byte) {},
		})
		require.NoError(t, err)
		defer func() { _ = df.Close() }()
		f.SetDirectForwarder(df, true)

		pkt := buildIPv4(netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("8.8.8.8"), tcpSyn)
		consumeInside(f, pkt)

		assert.Empty(t, tunQ.writes, "direct-routed packet must not trigger rejectInside when directFwd is set")
		assert.Equal(t, int64(1), df.nat.rxPackets.Load())
	})

	t.Run("drops with rejectInside when directFwd is nil", func(t *testing.T) {
		f, tunQ := newDirectIface(true)
		pkt := buildIPv4(netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("8.8.8.8"), tcpSyn)
		consumeInside(f, pkt)

		assert.Len(t, tunQ.writes, 1, "direct-routed packet must fall back to rejectInside when directFwd is nil")
	})
}

func TestInterfaceCloseAndControlDirectForwarderOwnership(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	t.Run("Interface.Close closes directFwd when owned", func(t *testing.T) {
		var mu sync.Mutex
		var events []string
		record := func(ev string) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}

		dev := newShutdownableDevice(record)
		conn := newShutdownableConn(record)
		df, err := NewDirectForwarder(DirectForwarderOptions{
			Logger:         test.NewLogger(),
			FallbackMTU:    1380,
			DisableMetrics: true,
			SendReply:      func(netip.Addr, []byte) {},
		})
		require.NoError(t, err)
		spy := &spyUnderlayDialer{}
		df.underlayDialer = spy

		f := &Interface{
			inside:  dev,
			outside: conn,
			writers: []udp.Conn{conn},
			l:       test.NewLogger(),
		}
		f.SetDirectForwarder(df, true)
		f.wg.Add(1)

		ctrl := &Control{f: f, l: test.NewLogger()}
		assert.Same(t, df, ctrl.DirectForwarder())
		require.NoError(t, ctrl.rebindLocked())
		assert.Equal(t, int64(1), spy.rebinds.Load())

		require.NoError(t, f.Close())
		assert.Equal(t, int64(1), spy.closes.Load())

		df.nat.closeMu.RLock()
		closing := df.nat.closing
		df.nat.closeMu.RUnlock()
		assert.True(t, closing)
		require.NoError(t, f.wait())
	})

	t.Run("Interface.Close and Control.rebindLocked leave shared directFwd open when not owned", func(t *testing.T) {
		dev := newShutdownableDevice(nil)
		conn := newShutdownableConn(nil)
		df, err := NewDirectForwarder(DirectForwarderOptions{
			Logger:         test.NewLogger(),
			FallbackMTU:    1380,
			DisableMetrics: true,
			SendReply:      func(netip.Addr, []byte) {},
		})
		require.NoError(t, err)
		defer func() { _ = df.Close() }()
		spy := &spyUnderlayDialer{}
		df.underlayDialer = spy

		f := &Interface{
			inside:  dev,
			outside: conn,
			writers: []udp.Conn{conn},
			l:       test.NewLogger(),
		}
		f.wg.Add(1)

		ctrl := &Control{f: f, l: test.NewLogger()}
		ctrl.SetDirectForwarder(df, false)
		assert.Same(t, df, ctrl.DirectForwarder())
		require.NoError(t, ctrl.rebindLocked())
		assert.Equal(t, int64(0), spy.rebinds.Load())

		require.NoError(t, f.Close())
		assert.Equal(t, int64(0), spy.closes.Load())

		df.nat.closeMu.RLock()
		closing := df.nat.closing
		df.nat.closeMu.RUnlock()
		assert.False(t, closing)
		require.NoError(t, f.wait())
	})
}
