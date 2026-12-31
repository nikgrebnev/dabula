package mobile

import (
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type directTestCallback struct {
	protectAllow atomic.Bool
	protectCount atomic.Int64

	mu     sync.Mutex
	states []string
}

func newDirectTestCallback(allowProtect bool) *directTestCallback {
	cb := &directTestCallback{}
	cb.protectAllow.Store(allowProtect)
	return cb
}

func (c *directTestCallback) ProtectSocket(_ int) bool {
	c.protectCount.Add(1)
	return c.protectAllow.Load()
}

func (c *directTestCallback) ResolveConnectionUID(int, string, int, string, int) int { return -1 }
func (c *directTestCallback) OnLog(string, string)                                   {}
func (c *directTestCallback) OnConfigSynced(string, string)                          {}
func (c *directTestCallback) OnCertRenewed(string, string, int64)                    {}
func (c *directTestCallback) OnSyncPendingApproval(string, string)                   {}
func (c *directTestCallback) OnStateChanged(state string) {
	c.mu.Lock()
	c.states = append(c.states, state)
	c.mu.Unlock()
}

func pickLocalNonLoopbackUDPTarget(t *testing.T, exclude []netip.Prefix) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, netip.MustParseAddrPort("198.51.100.1:5353")
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}
			excluded := false
			for _, pfx := range exclude {
				if pfx.Contains(addr) {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
			pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.AsSlice(), Port: 0})
			if err != nil {
				continue
			}
			laddr := pc.LocalAddr().(*net.UDPAddr)
			return pc, netip.AddrPortFrom(addr, uint16(laddr.Port))
		}
	}
	return nil, netip.MustParseAddrPort("198.51.100.1:5353")
}

func waitTunPacket(t *testing.T, tun *mockTunIO, timeout time.Duration) []byte {
	t.Helper()
	select {
	case pkt := <-tun.writeCh:
		return pkt
	case <-time.After(timeout):
		t.Fatal("timed out waiting for packet written to mock TUN")
		return nil
	}
}

func TestMultiNode_DirectForwarderWiringOwnershipAndSendReply(t *testing.T) {
	qr1, qr2 := buildTwoTestQRs(t)
	cfgJSON := buildTestTwoNetworkJSON(t, qr1, qr2, nil)
	tun := newMockTunIO()
	cb := newDirectTestCallback(false)

	m, err := startMultiNodeWithIO(cfgJSON, tun, t.TempDir(), cb)
	require.NoError(t, err)
	require.NotNil(t, m)
	defer func() { _ = m.Stop() }()

	// One shared DirectForwarder is wired onto every network Control.
	require.NotNil(t, m.directFwd)
	require.Len(t, m.networks, 2)
	assert.Same(t, m.directFwd, m.networks[0].ctrl.DirectForwarder())
	assert.Same(t, m.directFwd, m.networks[1].ctrl.DirectForwarder())

	// Verify networkForDirectReply matches exact vpnIP4, overlay subnet, and fallback.
	assert.Same(t, m.networks[0], m.networkForDirectReply(m.networks[0].vpnIP))
	assert.Same(t, m.networks[1], m.networkForDirectReply(m.networks[1].vpnIP))
	assert.Same(t, m.networks[0], m.networkForDirectReply(netip.MustParseAddr("10.99.5.5")))
	assert.Same(t, m.networks[1], m.networkForDirectReply(netip.MustParseAddr("10.88.5.5")))
	assert.Same(t, m.networks[0], m.networkForDirectReply(m.tunIP))

	// Inject a TCP SYN from net-1 into the shared directFwd with ProtectSocket returning false.
	// DialControl must call cb.ProtectSocket and reject the dial, triggering an immediate TCP RST
	// delivered via SendReply -> onFromNebulaNet -> rewriteDstIPv4(m.tunIP4) -> tun.writeCh.
	beforeProtect := cb.protectCount.Load()
	remoteIP4 := [4]byte{198, 51, 100, 1}
	synNet1 := makeIPv4Packet(m.networks[0].vpnIP4, remoteIP4, ipProtoTCP, nil, makeTCPSegment(51001, 443, 0x02, nil))
	m.directFwd.HandlePacket(synNet1)

	rstPkt := waitTunPacket(t, tun, 3*time.Second)
	assert.Greater(t, cb.protectCount.Load(), beforeProtect, "DialControl must invoke cb.ProtectSocket")
	require.GreaterOrEqual(t, len(rstPkt), ipv4MinHeaderLen+tcpMinHeaderLen)
	assert.Equal(t, byte(ipProtoTCP), rstPkt[9])
	assert.Equal(t, remoteIP4[:], rstPkt[12:16])
	assert.Equal(t, m.tunIP4[:], rstPkt[16:20], "SendReply must rewrite dst IPv4 to m.tunIP4")
	ihl := int(rstPkt[0]&0x0f) << 2
	assert.Equal(t, uint16(443), binary.BigEndian.Uint16(rstPkt[ihl:ihl+2]))
	assert.Equal(t, uint16(51001), binary.BigEndian.Uint16(rstPkt[ihl+2:ihl+4]))
	assert.NotZero(t, rstPkt[ihl+13]&0x04, "rejected dial must produce a TCP RST")

	// Verify SendReply preserves mobileDNSBridge.maybeInterceptFromNebula for matching net-2 flows.
	db := m.dnsBridge.Load()
	require.NotNil(t, db)
	ns2 := db.netsByID["net-2"]
	require.NotNil(t, ns2)
	_, _, err = ns2.ensureGvisorStack()
	require.NoError(t, err)

	dnsLocalPort, ok := ns2.ports.alloc(ipProtoTCP, remoteIP4, 53)
	require.True(t, ok)
	defer ns2.ports.release(dnsLocalPort)

	beforeDNSIP := ns2.gvStack.Stats().IP.PacketsReceived.Value()
	synDNS := makeIPv4Packet(m.networks[1].vpnIP4, remoteIP4, ipProtoTCP, nil, makeTCPSegment(dnsLocalPort, 53, 0x02, nil))
	m.directFwd.HandlePacket(synDNS)

	require.Eventually(t, func() bool {
		return ns2.gvStack.Stats().IP.PacketsReceived.Value() > beforeDNSIP
	}, 3*time.Second, 10*time.Millisecond, "directFwd SendReply must route matching net-2 replies into dnsBridge")

	select {
	case leaked := <-tun.writeCh:
		t.Fatalf("dnsBridge-intercepted direct reply must not reach TUN, got %d bytes", len(leaked))
	case <-time.After(50 * time.Millisecond):
	}

	// Prove per-network ctrl does NOT own directFwd (ownsDirectFwd == false):
	// stopping net-1's Control individually must leave the shared directFwd open for net-2.
	m.networks[0].ctrl.Stop()
	_ = m.networks[0].memDev.Close()
	<-m.networks[0].waitCh

	beforeProtect = cb.protectCount.Load()
	synNet2 := makeIPv4Packet(m.networks[1].vpnIP4, remoteIP4, ipProtoTCP, nil, makeTCPSegment(51002, 443, 0x02, nil))
	m.directFwd.HandlePacket(synNet2)

	rstNet2 := waitTunPacket(t, tun, 3*time.Second)
	assert.Greater(t, cb.protectCount.Load(), beforeProtect)
	assert.Equal(t, m.tunIP4[:], rstNet2[16:20])
	ihl2 := int(rstNet2[0]&0x0f) << 2
	assert.Equal(t, uint16(51002), binary.BigEndian.Uint16(rstNet2[ihl2+2:ihl2+4]))

	// Desktop nil callback must be nil-safe.
	if runtime.GOOS != "android" {
		assert.Nil(t, makeMobileDirectDialControl(nil))
	}
}

func TestMultiNode_DirectForwarderRebindCallsNotifyRebindOnce(t *testing.T) {
	qr1, qr2 := buildTwoTestQRs(t)
	cfgJSON := buildTestTwoNetworkJSON(t, qr1, qr2, nil)
	tun := newMockTunIO()
	cb := newDirectTestCallback(true)

	m, err := startMultiNodeWithIO(cfgJSON, tun, t.TempDir(), cb)
	require.NoError(t, err)
	require.NotNil(t, m)
	defer func() { _ = m.Stop() }()

	exclude := []netip.Prefix{
		netip.MustParsePrefix("10.99.0.0/16"),
		netip.MustParsePrefix("10.88.0.0/16"),
		netip.MustParsePrefix("100.64.250.2/32"),
	}
	echoSrv, target := pickLocalNonLoopbackUDPTarget(t, exclude)
	if echoSrv != nil {
		defer func() { _ = echoSrv.Close() }()
		go func() {
			buf := make([]byte, 2048)
			for {
				n, raddr, rerr := echoSrv.ReadFromUDP(buf)
				if rerr != nil {
					return
				}
				_, _ = echoSrv.WriteToUDP(buf[:n], raddr)
			}
		}()
	}

	dst4 := target.Addr().As4()
	dstPort := target.Port()
	sendUDP := func(payload string) {
		pkt := makeIPv4Packet(m.networks[0].vpnIP4, dst4, ipProtoUDP, nil, makeUDPSegment(54321, dstPort, []byte(payload)))
		m.directFwd.HandlePacket(pkt)
	}

	// First UDP packet creates a directFwd UDP session and invokes ProtectSocket once.
	before := cb.protectCount.Load()
	sendUDP("ping-1")
	require.Eventually(t, func() bool {
		return cb.protectCount.Load() == before+1
	}, 3*time.Second, 10*time.Millisecond)
	if echoSrv != nil {
		reply := waitTunPacket(t, tun, 3*time.Second)
		assert.Equal(t, m.tunIP4[:], reply[16:20])
	}

	// Rebinding per-network Controls directly must NOT call directFwd.NotifyRebind()
	// because each Control has ownsDirectFwd == false.
	require.NoError(t, m.networks[0].ctrl.Rebind())
	require.NoError(t, m.networks[1].ctrl.Rebind())

	if echoSrv != nil {
		// Existing UDP session must still be alive: packet #2 reuses it without re-dialing.
		sendUDP("ping-2")
		reply := waitTunPacket(t, tun, 3*time.Second)
		assert.Equal(t, m.tunIP4[:], reply[16:20])
		assert.Equal(t, before+1, cb.protectCount.Load(), "per-network ctrl.Rebind must not rebind shared directFwd")
	}

	// MultiNode.Rebind() must call directFwd.NotifyRebind() once, aborting active sessions
	// so the next packet on the same 4-tuple dials a fresh protected socket.
	require.NoError(t, m.Rebind())
	sendUDP("ping-3")
	require.Eventually(t, func() bool {
		return cb.protectCount.Load() >= before+2
	}, 3*time.Second, 10*time.Millisecond)
	if echoSrv != nil {
		reply := waitTunPacket(t, tun, 3*time.Second)
		assert.Equal(t, m.tunIP4[:], reply[16:20])
		assert.Equal(t, before+2, cb.protectCount.Load())
	}
}

func TestMultiNode_DirectForwarderStopAndRollbackTeardownOrderAndNoLeaks(t *testing.T) {
	// Warm up background runtime state before taking goroutine baselines.
	runtime.GC()

	t.Run("Stop waits networks and closes directFwd before releaseProtect", func(t *testing.T) {
		beforeGoroutines := runtime.NumGoroutine()

		qr1, qr2 := buildTwoTestQRs(t)
		cfgJSON := buildTestTwoNetworkJSON(t, qr1, qr2, nil)
		tun := newMockTunIO()
		cb := newDirectTestCallback(false)

		var (
			releaseCalled      atomic.Bool
			stopChClosedAtRel  atomic.Bool
			allWaitClosedAtRel atomic.Bool
			directClosedAtRel  atomic.Bool
			targetMultiNode    atomic.Pointer[MultiNode]
		)

		defaultProtectMgr.mu.Lock()
		origRegister := defaultProtectMgr.registerFn
		defaultProtectMgr.registerFn = func(fn func(int) bool) {
			if origRegister != nil {
				origRegister(fn)
			}
			if fn != nil {
				return
			}
			m := targetMultiNode.Load()
			if m == nil {
				return
			}
			releaseCalled.Store(true)

			select {
			case <-m.stopCh:
				stopChClosedAtRel.Store(true)
			default:
			}

			allWaited := true
			for _, mn := range m.networks {
				if mn.waitCh == nil {
					continue
				}
				select {
				case <-mn.waitCh:
				default:
					allWaited = false
				}
			}
			allWaitClosedAtRel.Store(allWaited)

			// Injecting into a closed directFwd must be a no-op and never invoke ProtectSocket.
			beforeProbe := cb.protectCount.Load()
			probe := makeIPv4Packet(m.networks[0].vpnIP4, [4]byte{198, 51, 100, 1}, ipProtoTCP, nil, makeTCPSegment(52001, 443, 0x02, nil))
			m.directFwd.HandlePacket(probe)
			time.Sleep(25 * time.Millisecond)
			directClosedAtRel.Store(cb.protectCount.Load() == beforeProbe)
		}
		defaultProtectMgr.mu.Unlock()
		t.Cleanup(func() {
			defaultProtectMgr.mu.Lock()
			defaultProtectMgr.registerFn = origRegister
			defaultProtectMgr.mu.Unlock()
		})

		m, err := startMultiNodeWithIO(cfgJSON, tun, t.TempDir(), cb)
		require.NoError(t, err)
		require.NotNil(t, m)
		targetMultiNode.Store(m)

		// Confirm directFwd is active before Stop.
		before := cb.protectCount.Load()
		syn := makeIPv4Packet(m.networks[0].vpnIP4, [4]byte{198, 51, 100, 1}, ipProtoTCP, nil, makeTCPSegment(52000, 443, 0x02, nil))
		m.directFwd.HandlePacket(syn)
		_ = waitTunPacket(t, tun, 3*time.Second)
		assert.Greater(t, cb.protectCount.Load(), before)

		require.NoError(t, m.Stop())
		require.NoError(t, m.Stop())

		assert.True(t, releaseCalled.Load(), "Stop must release socket protection")
		assert.True(t, stopChClosedAtRel.Load(), "stopCh must be closed before releaseProtect")
		assert.True(t, allWaitClosedAtRel.Load(), "all network waitCh must finish before releaseProtect")
		assert.True(t, directClosedAtRel.Load(), "directFwd must be closed before releaseProtect")
		assert.True(t, tun.closed.Load())

		require.Eventuallyf(t, func() bool {
			return runtime.NumGoroutine() <= beforeGoroutines+3
		}, 3*time.Second, 20*time.Millisecond, "Stop must not leak goroutines (before=%d, now=%d)", beforeGoroutines, runtime.NumGoroutine())
	})

	t.Run("rollback closes stopCh and directFwd before releaseProtect without leaks", func(t *testing.T) {
		beforeGoroutines := runtime.NumGoroutine()

		qr1, qr2 := buildTwoTestQRs(t)
		// Loopback exit IP 127.0.0.1 fails applyAppRoutes after directFwd and both networks start.
		badRoutesJSON := buildTestTwoNetworkJSON(t, qr1, qr2, []map[string]any{
			{"uid": 1001, "network_id": "net-1", "exits": []string{"127.0.0.1"}},
		})

		tun := newMockTunIO()
		cb := newDirectTestCallback(false)

		var (
			capturedM          atomic.Pointer[MultiNode]
			releaseCalled      atomic.Bool
			stopChClosedAtRel  atomic.Bool
			waitClosedAtRel    atomic.Bool
			directExistedAtRel atomic.Bool
			directClosedAtRel  atomic.Bool
		)

		origInitHook := testOnMultiNodeInit
		testOnMultiNodeInit = func(m *MultiNode) {
			capturedM.Store(m)
		}
		t.Cleanup(func() {
			testOnMultiNodeInit = origInitHook
		})

		defaultProtectMgr.mu.Lock()
		origRegister := defaultProtectMgr.registerFn
		defaultProtectMgr.registerFn = func(fn func(int) bool) {
			if origRegister != nil {
				origRegister(fn)
			}
			if fn != nil {
				return
			}
			m := capturedM.Load()
			if m == nil {
				return
			}
			releaseCalled.Store(true)

			select {
			case <-m.stopCh:
				stopChClosedAtRel.Store(true)
			default:
			}

			allWaited := true
			for _, mn := range m.networks {
				if mn.waitCh == nil {
					continue
				}
				select {
				case <-mn.waitCh:
				default:
					allWaited = false
				}
			}
			waitClosedAtRel.Store(allWaited)

			if m.directFwd != nil {
				directExistedAtRel.Store(true)
				beforeProbe := cb.protectCount.Load()
				probe := makeIPv4Packet(m.networks[0].vpnIP4, [4]byte{198, 51, 100, 1}, ipProtoTCP, nil, makeTCPSegment(52002, 443, 0x02, nil))
				m.directFwd.HandlePacket(probe)
				time.Sleep(25 * time.Millisecond)
				directClosedAtRel.Store(cb.protectCount.Load() == beforeProbe)
			}
		}
		defaultProtectMgr.mu.Unlock()
		t.Cleanup(func() {
			defaultProtectMgr.mu.Lock()
			defaultProtectMgr.registerFn = origRegister
			defaultProtectMgr.mu.Unlock()
		})

		m, err := startMultiNodeWithIO(badRoutesJSON, tun, t.TempDir(), cb)
		require.Error(t, err)
		assert.Nil(t, m)

		assert.True(t, releaseCalled.Load(), "rollback must release socket protection")
		assert.True(t, stopChClosedAtRel.Load(), "rollback must close stopCh before releaseProtect")
		assert.True(t, waitClosedAtRel.Load(), "rollback must wait started networks before releaseProtect")
		assert.True(t, directExistedAtRel.Load(), "directFwd must have been created before rollback")
		assert.True(t, directClosedAtRel.Load(), "rollback must close directFwd before releaseProtect")
		assert.True(t, tun.closed.Load())

		require.Eventuallyf(t, func() bool {
			return runtime.NumGoroutine() <= beforeGoroutines+3
		}, 3*time.Second, 20*time.Millisecond, "rollback must not leak goroutines (before=%d, now=%d)", beforeGoroutines, runtime.NumGoroutine())
	})
}
