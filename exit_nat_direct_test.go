package nebula

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvheader "gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	gvipv6 "gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	gvtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	gvudp "gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type directTestPeerNet struct {
	clientIP4 netip.Addr
	clientIP6 netip.Addr
	clientS   *stack.Stack
	clientEP  *channel.Endpoint
	exitNat   *exitNat
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	mu     sync.Mutex
	sawRST bool
}

func newDirectTestPeerNet(t *testing.T, opts exitNatOptions) *directTestPeerNet {
	t.Helper()
	clientIP4 := netip.MustParseAddr("10.42.0.2")
	clientIP6 := netip.MustParseAddr("fd42::2")
	vpnNets := new(bart.Lite)
	vpnNets.Insert(netip.MustParsePrefix("10.42.0.0/16"))
	vpnNets.Insert(netip.MustParsePrefix("fd42::/48"))

	ctx, cancel := context.WithCancel(context.Background())
	p := &directTestPeerNet{
		clientIP4: clientIP4,
		clientIP6: clientIP6,
		cancel:    cancel,
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			gvipv4.NewProtocolWithOptions(gvipv4.Options{AllowExternalLoopbackTraffic: true}),
			gvipv6.NewProtocolWithOptions(gvipv6.Options{AllowExternalLoopbackTraffic: true}),
		},
		TransportProtocols: []stack.TransportProtocolFactory{gvtcp.NewProtocol, gvudp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	require.Nil(t, s.SetTransportProtocolOption(gvtcp.ProtocolNumber, &sack))
	ep := channel.New(1024, 1500, "")
	require.Nil(t, s.CreateNIC(1, ep))
	require.Nil(t, s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          gvipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(clientIP4.As4()).WithPrefix(),
	}, stack.AddressProperties{}))
	require.Nil(t, s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          gvipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom16(clientIP6.As16()).WithPrefix(),
	}, stack.AddressProperties{}))
	v4Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom(strings.Repeat("\x00", 4)))
	v6Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom16([16]byte{}), tcpip.MaskFrom(strings.Repeat("\x00", 16)))
	s.SetRouteTable([]tcpip.Route{
		{Destination: v4Sub, NIC: 1},
		{Destination: v6Sub, NIC: 1},
	})
	p.clientS = s
	p.clientEP = ep

	if opts.VpnNetworks == nil {
		opts.VpnNetworks = vpnNets
	}
	if opts.Logger == nil {
		opts.Logger = test.NewLogger()
	}
	opts.allowLoopback = true
	opts.SendReply = func(dstVpnIP netip.Addr, raw []byte) {
		p.recordFlags(raw)
		if ctx.Err() != nil {
			return
		}
		var proto tcpip.NetworkProtocolNumber
		switch dstVpnIP.Unmap() {
		case clientIP4:
			proto = gvheader.IPv4ProtocolNumber
		case clientIP6:
			proto = gvheader.IPv6ProtocolNumber
		default:
			return
		}
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(bytes.Clone(raw)),
		})
		ep.InjectInbound(proto, pb)
		pb.DecRef()
	}

	en, err := newExitNat(ctx, opts)
	require.NoError(t, err)
	p.exitNat = en

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := bytes.Clone(v.AsSlice())
			v.Release()
			pkt.DecRef()
			if len(raw) < 1 {
				continue
			}
			switch raw[0] >> 4 {
			case 4:
				if len(raw) >= 20 {
					src, _ := netip.AddrFromSlice(raw[12:16])
					dst, _ := netip.AddrFromSlice(raw[16:20])
					en.HandleInbound(raw, src, dst)
				}
			case 6:
				if len(raw) >= 40 {
					src, _ := netip.AddrFromSlice(raw[8:24])
					dst, _ := netip.AddrFromSlice(raw[24:40])
					en.HandleInbound(raw, src, dst)
				}
			}
		}
	}()
	return p
}

func (p *directTestPeerNet) recordFlags(raw []byte) {
	if len(raw) < 20 {
		return
	}
	var tcpOff int
	switch raw[0] >> 4 {
	case 4:
		if raw[9] != iputil.IPProtocolTCP {
			return
		}
		tcpOff = int(raw[0]&0x0f) << 2
	case 6:
		if len(raw) < 40 || raw[6] != iputil.IPProtocolTCP {
			return
		}
		tcpOff = 40
	default:
		return
	}
	if len(raw) >= tcpOff+20 && raw[tcpOff+13]&0x04 != 0 {
		p.mu.Lock()
		p.sawRST = true
		p.mu.Unlock()
	}
}

func (p *directTestPeerNet) sawTCPReset() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sawRST
}

func (p *directTestPeerNet) close() {
	p.cancel()
	p.clientEP.Close()
	p.wg.Wait()
	_ = p.exitNat.Close()
	_ = p.clientS.RemoveNIC(1)
	p.clientS.Destroy()
}

func TestExitNatDirectDenyTableAndOptions(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	vpnNets := new(bart.Lite)
	vpnNets.Insert(netip.MustParsePrefix("10.42.0.0/16"))
	vpnNets.Insert(netip.MustParsePrefix("fd42::/48"))

	defaultPol := &exitNatPolicy{
		maxTCPConns:    64,
		maxUDPSessions: 64,
		tcpDialTimeout: 5 * time.Second,
		tcpIdleTimeout: 30 * time.Second,
		udpIdleTimeout: 30 * time.Second,
		denyTable:      exitNatDefaultDenyTable,
	}

	enDirect, err := newExitNat(context.Background(), exitNatOptions{
		Direct:             true,
		DisableClientStats: true,
		Policy:             defaultPol,
		VpnNetworks:        vpnNets,
		FallbackMTU:        1380,
		ChannelSize:        256,
		MaxInFlight:        128,
		Logger:             test.NewLogger(),
		SendReply:          func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer enDirect.Close()

	assert.Equal(t, uint32(1380), enDirect.linkEP.MTU())
	assert.Equal(t, 256, enDirect.channelSize)
	assert.Equal(t, 128, enDirect.maxInFlight)

	// Direct mode allows RFC1918, CGNAT, ULA, and public targets.
	for _, ip := range []string{
		"10.0.0.1", "172.16.5.4", "192.168.1.10", "100.64.0.1",
		"fc00::1", "fd12:3456::1", "1.1.1.1", "2606:4700::1",
	} {
		assert.Falsef(t, enDirect.isDenied(defaultPol, netip.MustParseAddr(ip)), "expected %s allowed in direct mode", ip)
	}

	// Direct mode always denies loopback, always-denied, link-local/IMDS, and vpnNetworks.
	for _, ip := range []string{
		"127.0.0.1", "::1",
		"0.0.0.1", "::", "224.0.0.1", "ff02::1", "255.255.255.255",
		"169.254.169.254", "fe80::1",
		"10.42.0.9", "fd42::99",
	} {
		assert.Truef(t, enDirect.isDenied(defaultPol, netip.MustParseAddr(ip)), "expected %s denied in direct mode", ip)
	}

	// Direct mode clamps linkEP MTU to at least 1280 when FallbackMTU < 1280.
	enSmallMTU, err := newExitNat(context.Background(), exitNatOptions{
		Direct:      true,
		Policy:      defaultPol,
		FallbackMTU: 900,
		Logger:      test.NewLogger(),
		SendReply:   func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer enSmallMTU.Close()
	assert.Equal(t, uint32(1280), enSmallMTU.linkEP.MTU())

	// Non-direct exit_nat preserves overlay.MaxMTU and RFC1918 default deny behavior.
	enExit, err := newExitNat(context.Background(), exitNatOptions{
		Policy:         defaultPol,
		VpnNetworks:    vpnNets,
		FallbackMTU:    1380,
		DisableMetrics: true,
		Logger:         test.NewLogger(),
		SendReply:      func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer enExit.Close()
	assert.Equal(t, uint32(overlay.MaxMTU), enExit.linkEP.MTU())
	for _, ip := range []string{"10.0.0.1", "172.16.5.4", "192.168.1.10", "100.64.0.1", "fc00::1"} {
		assert.Truef(t, enExit.isDenied(defaultPol, netip.MustParseAddr(ip)), "expected %s denied in exit_nat mode", ip)
	}

	// DisableClientStats prevents populating per-client stats on HandleInbound.
	assert.True(t, enDirect.HandleInbound([]byte{0x45}, netip.MustParseAddr("10.42.0.2"), netip.MustParseAddr("192.168.1.1")))
	assert.Empty(t, enDirect.Status().Clients)
}

func TestExitNatMetricsPrefixAndDisableMetrics(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	pol := &exitNatPolicy{
		maxTCPConns:    64,
		maxUDPSessions: 64,
		tcpDialTimeout: 5 * time.Second,
		tcpIdleTimeout: 30 * time.Second,
		udpIdleTimeout: 30 * time.Second,
	}

	// Standard exit_nat instance using default "exit_nat." prefix.
	enExit, err := newExitNat(context.Background(), exitNatOptions{
		Policy:    pol,
		Logger:    test.NewLogger(),
		SendReply: func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer enExit.Close()

	// Direct instance with empty MetricsPrefix automatically skips global go-metrics registration.
	enDirectDefault, err := newExitNat(context.Background(), exitNatOptions{
		Direct:    true,
		Policy:    pol,
		Logger:    test.NewLogger(),
		SendReply: func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer enDirectDefault.Close()
	assert.IsType(t, metrics.NilCounter{}, enDirectDefault.metricRxPackets)
	assert.IsType(t, metrics.NilGauge{}, enDirectDefault.metricTCPActive)

	// Direct instance with custom MetricsPrefix registers under distinct names with zero collision.
	customPrefix := "directfwd_test_collision."
	enDirectPrefixed, err := newExitNat(context.Background(), exitNatOptions{
		Direct:        true,
		MetricsPrefix: customPrefix,
		Policy:        pol,
		Logger:        test.NewLogger(),
		SendReply:     func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer enDirectPrefixed.Close()
	defer func() {
		for _, suffix := range []string{
			"rx.packets", "tx.packets", "rx.bytes", "tx.bytes",
			"dropped.denied", "dropped.mtu",
			"tcp.active", "tcp.rejected", "tcp.dial_errors",
			"udp.active", "udp.rejected",
		} {
			metrics.DefaultRegistry.Unregister(customPrefix + suffix)
		}
	}()

	// Explicit DisableMetrics also skips global registration even with a prefix set.
	enDisabled, err := newExitNat(context.Background(), exitNatOptions{
		DisableMetrics: true,
		MetricsPrefix:  "should_not_register.",
		Policy:         pol,
		Logger:         test.NewLogger(),
		SendReply:      func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer enDisabled.Close()
	assert.IsType(t, metrics.NilCounter{}, enDisabled.metricRxPackets)
	assert.Nil(t, metrics.DefaultRegistry.Get("should_not_register.rx.packets"))

	beforeExitRx := enExit.metricRxPackets.Count()
	beforePrefixedRx := enDirectPrefixed.metricRxPackets.Count()

	src := netip.MustParseAddr("10.42.0.2")
	dst := netip.MustParseAddr("1.1.1.1")
	enDirectDefault.HandleInbound([]byte{0x45}, src, dst)
	enDirectPrefixed.HandleInbound([]byte{0x45}, src, dst)

	assert.Equal(t, beforeExitRx, enExit.metricRxPackets.Count(), "direct instances must not increment exit_nat global counters")
	assert.Equal(t, beforePrefixedRx+1, enDirectPrefixed.metricRxPackets.Count())
	assert.NotNil(t, metrics.DefaultRegistry.Get(customPrefix+"rx.packets"))
}

func TestExitNatNotifyRebindKeepsEgressAlive(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpSrv.Close()
	udpDone := make(chan struct{})
	go func() {
		defer close(udpDone)
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpSrv.WriteTo(buf[:n], addr)
		}
	}()

	var dialControlCalls atomic.Int64
	pol := &exitNatPolicy{
		maxTCPConns:    64,
		maxUDPSessions: 64,
		tcpDialTimeout: 5 * time.Second,
		tcpIdleTimeout: 30 * time.Second,
		udpIdleTimeout: 30 * time.Second,
	}
	pn := newDirectTestPeerNet(t, exitNatOptions{
		Direct:             true,
		DisableClientStats: true,
		Policy:             pol,
		FallbackMTU:        1380,
		DialControl: func(_, _ string, _ syscall.RawConn) error {
			dialControlCalls.Add(1)
			return nil
		},
	})
	defer func() {
		pn.close()
		_ = ln.Close()
		_ = udpSrv.Close()
		srvWG.Wait()
		<-udpDone
	}()

	tcpDst := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: uint16(ln.Addr().(*net.TCPAddr).Port),
	}
	c1, err := gonet.DialContextTCP(context.Background(), pn.clientS, tcpDst, gvipv4.ProtocolNumber)
	require.NoError(t, err)
	defer c1.Close()

	_, err = c1.Write([]byte("ping1"))
	require.NoError(t, err)
	buf := make([]byte, 16)
	_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c1.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "ping1", string(buf[:n]))

	udpDst := &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: uint16(udpSrv.LocalAddr().(*net.UDPAddr).Port),
	}
	u1, err := gonet.DialUDP(pn.clientS, &tcpip.FullAddress{NIC: 1, Port: 41001}, udpDst, gvipv4.ProtocolNumber)
	require.NoError(t, err)
	defer u1.Close()
	_, err = u1.Write([]byte("udp1"))
	require.NoError(t, err)
	_ = u1.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = u1.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "udp1", string(buf[:n]))

	assert.GreaterOrEqual(t, dialControlCalls.Load(), int64(2))

	oldSessCtx := pn.exitNat.currentSessionContext()
	pn.exitNat.NotifyRebind()

	require.Error(t, oldSessCtx.Err(), "NotifyRebind must cancel previous sessCtx")
	require.NoError(t, pn.exitNat.currentSessionContext().Err(), "NotifyRebind must install fresh sessCtx")
	require.NoError(t, pn.exitNat.ctx.Err(), "NotifyRebind must not cancel lifetime ctx")

	// Existing TCP connection must be aborted (RST) and all active sessions drained.
	_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = c1.Read(buf)
	require.Error(t, err)
	assert.Eventually(t, func() bool {
		return pn.sawTCPReset() && pn.exitNat.tcpActive.Load() == 0 && pn.exitNat.udpActive.Load() == 0
	}, 3*time.Second, 10*time.Millisecond)

	// egressLoop must still be alive for subsequent TCP and UDP traffic.
	c2, err := gonet.DialContextTCP(context.Background(), pn.clientS, tcpDst, gvipv4.ProtocolNumber)
	require.NoError(t, err)
	defer c2.Close()
	_, err = c2.Write([]byte("after-rebind"))
	require.NoError(t, err)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = c2.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "after-rebind", string(buf[:n]))

	u2, err := gonet.DialUDP(pn.clientS, &tcpip.FullAddress{NIC: 1, Port: 41002}, udpDst, gvipv4.ProtocolNumber)
	require.NoError(t, err)
	defer u2.Close()
	_, err = u2.Write([]byte("udp2"))
	require.NoError(t, err)
	_ = u2.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = u2.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "udp2", string(buf[:n]))
}

func TestExitNatAbortMatchingSelective(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln4.Close()

	ln6, err := net.Listen("tcp6", "[::1]:0")
	require.NoError(t, err)
	defer ln6.Close()

	var srvWG sync.WaitGroup
	serveEcho := func(ln net.Listener) {
		defer srvWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}
	srvWG.Add(2)
	go serveEcho(ln4)
	go serveEcho(ln6)

	pol := &exitNatPolicy{
		maxTCPConns:    64,
		maxUDPSessions: 64,
		tcpDialTimeout: 5 * time.Second,
		tcpIdleTimeout: 30 * time.Second,
		udpIdleTimeout: 30 * time.Second,
	}
	pn := newDirectTestPeerNet(t, exitNatOptions{
		Direct:             true,
		DisableClientStats: true,
		Policy:             pol,
		FallbackMTU:        1380,
	})
	defer func() {
		pn.close()
		_ = ln4.Close()
		_ = ln6.Close()
		srvWG.Wait()
	}()

	// Connection 1 to 127.0.0.1 (IPv4)
	dst4 := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: uint16(ln4.Addr().(*net.TCPAddr).Port),
	}
	c4, err := gonet.DialContextTCP(context.Background(), pn.clientS, dst4, gvipv4.ProtocolNumber)
	require.NoError(t, err)
	defer c4.Close()

	// Connection 2 to ::1 (IPv6) — also exercises gvipv6 AllowExternalLoopbackTraffic
	dst6 := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom16(netip.MustParseAddr("::1").As16()),
		Port: uint16(ln6.Addr().(*net.TCPAddr).Port),
	}
	c6, err := gonet.DialContextTCP(context.Background(), pn.clientS, dst6, gvipv6.ProtocolNumber)
	require.NoError(t, err)
	defer c6.Close()

	buf := make([]byte, 32)
	_, err = c4.Write([]byte("v4-hello"))
	require.NoError(t, err)
	_ = c4.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c4.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "v4-hello", string(buf[:n]))

	_, err = c6.Write([]byte("v6-hello"))
	require.NoError(t, err)
	_ = c6.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = c6.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "v6-hello", string(buf[:n]))

	// Selectively abort only 127.0.0.1; ::1 must remain healthy.
	v4Target := netip.MustParseAddr("127.0.0.1")
	pn.exitNat.AbortMatching(func(ip netip.Addr) bool {
		return ip == v4Target
	})

	_ = c4.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = c4.Read(buf)
	require.Error(t, err, "matching session must be aborted")
	assert.Eventually(t, func() bool {
		return pn.exitNat.tcpActive.Load() == 1
	}, 3*time.Second, 10*time.Millisecond)

	// Non-matching ::1 session continues working cleanly.
	_, err = c6.Write([]byte("v6-still-alive"))
	require.NoError(t, err)
	_ = c6.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = c6.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "v6-still-alive", string(buf[:n]))
}

type panicOnDoubleCloser struct {
	closed atomic.Int64
}

func (c *panicOnDoubleCloser) Close() error {
	if c.closed.Add(1) > 1 {
		panic("double close")
	}
	return nil
}

func TestExitNatTCPTeardownSingleShotRace(t *testing.T) {
	t.Run("graceful close wins over later abort", func(t *testing.T) {
		var abortCount, closeCount atomic.Int64
		up := &panicOnDoubleCloser{}
		td := makeTCPTeardown(
			func() { abortCount.Add(1) },
			func() error { closeCount.Add(1); return nil },
			up,
		)
		td(false)
		td(true)
		td(false)
		assert.Equal(t, int64(0), abortCount.Load())
		assert.Equal(t, int64(1), closeCount.Load())
		assert.Equal(t, int64(1), up.closed.Load())
	})

	t.Run("abort wins over later graceful defer", func(t *testing.T) {
		var abortCount, closeCount atomic.Int64
		up := &panicOnDoubleCloser{}
		td := makeTCPTeardown(
			func() { abortCount.Add(1) },
			func() error { closeCount.Add(1); return nil },
			up,
		)
		td(true)
		td(false)
		td(true)
		assert.Equal(t, int64(1), abortCount.Load())
		assert.Equal(t, int64(0), closeCount.Load())
		assert.Equal(t, int64(1), up.closed.Load())
	})

	t.Run("concurrent race executes exactly once", func(t *testing.T) {
		var abortCount, closeCount atomic.Int64
		up := &panicOnDoubleCloser{}
		td := makeTCPTeardown(
			func() { abortCount.Add(1) },
			func() error { closeCount.Add(1); return nil },
			up,
		)
		const workers = 64
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := range workers {
			go func(abort bool) {
				defer wg.Done()
				<-start
				td(abort)
			}(i%2 == 0)
		}
		close(start)
		wg.Wait()

		assert.Equal(t, int64(1), abortCount.Load()+closeCount.Load())
		assert.Equal(t, int64(1), up.closed.Load())
	})
}

func makeTestICMPv6Packet(src, dst netip.Addr, icmpType gvheader.ICMPv6Type, code gvheader.ICMPv6Code, payload []byte) []byte {
	icmpLen := gvheader.ICMPv6EchoMinimumSize + len(payload)
	pkt := make([]byte, exitNatIPv6HdrLen+icmpLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(icmpLen))
	pkt[6] = byte(gvheader.ICMPv6ProtocolNumber)
	pkt[7] = 64
	copy(pkt[8:24], src.AsSlice())
	copy(pkt[24:40], dst.AsSlice())

	icmpHdr := gvheader.ICMPv6(pkt[exitNatIPv6HdrLen:])
	icmpHdr.SetType(icmpType)
	icmpHdr.SetCode(code)
	icmpHdr.SetIdent(0x1234)
	icmpHdr.SetSequence(1)
	copy(icmpHdr.Payload(), payload)
	icmpHdr.SetChecksum(0)
	csum := gvheader.ICMPv6Checksum(gvheader.ICMPv6ChecksumParams{
		Header: icmpHdr,
		Src:    tcpip.AddrFrom16(src.As16()),
		Dst:    tcpip.AddrFrom16(dst.As16()),
	})
	icmpHdr.SetChecksum(csum)
	return pkt
}

func TestExitNatICMPv6EchoSuppression(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	t.Run("handler returns true only for ICMPv6EchoRequest", func(t *testing.T) {
		assert.False(t, handleICMPv6Default(stack.TransportEndpointID{}, nil))

		makePB := func(data []byte) *stack.PacketBuffer {
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(data),
			})
			pb.TransportHeader().Consume(len(data))
			return pb
		}

		reqPB := makePB([]byte{byte(gvheader.ICMPv6EchoRequest), 0, 0, 0, 0, 1, 0, 1})
		defer reqPB.DecRef()
		assert.True(t, handleICMPv6Default(stack.TransportEndpointID{}, reqPB))

		repPB := makePB([]byte{byte(gvheader.ICMPv6EchoReply), 0, 0, 0, 0, 1, 0, 1})
		defer repPB.DecRef()
		assert.False(t, handleICMPv6Default(stack.TransportEndpointID{}, repPB))

		unreachPB := makePB([]byte{byte(gvheader.ICMPv6DstUnreachable), 0, 0, 0, 0, 0, 0, 0})
		defer unreachPB.DecRef()
		assert.False(t, handleICMPv6Default(stack.TransportEndpointID{}, unreachPB))

		shortPB := makePB([]byte{byte(gvheader.ICMPv6EchoRequest), 0})
		defer shortPB.DecRef()
		assert.False(t, handleICMPv6Default(stack.TransportEndpointID{}, shortPB))
	})

	t.Run("stack does not synthesize local ICMPv6 echo reply", func(t *testing.T) {
		var replyCount atomic.Int64
		en, err := newExitNat(context.Background(), exitNatOptions{
			Direct: true,
			Policy: &exitNatPolicy{
				maxTCPConns:    64,
				maxUDPSessions: 64,
				tcpDialTimeout: 5 * time.Second,
				tcpIdleTimeout: 30 * time.Second,
				udpIdleTimeout: 30 * time.Second,
			},
			Logger: test.NewLogger(),
			SendReply: func(netip.Addr, []byte) {
				replyCount.Add(1)
			},
		})
		require.NoError(t, err)
		defer en.Close()

		src := netip.MustParseAddr("fd42::2")
		dst := netip.MustParseAddr("2606:4700::1")
		req := makeTestICMPv6Packet(src, dst, gvheader.ICMPv6EchoRequest, 0, []byte("ping6"))
		assert.True(t, en.HandleInbound(req, src, dst))

		// Allow gVisor processing to settle; no spoofed Echo Reply may be emitted.
		time.Sleep(50 * time.Millisecond)
		assert.Zero(t, replyCount.Load(), "gVisor must not spoof local ICMPv6 Echo Reply")
	})
}
