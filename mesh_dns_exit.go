package nebula

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

const exitDNSBindRetryLimit = 3

// ExitDNSExchange resolves DNS queries on desktop hosts through a specific
// Nebula exit IP by binding an ephemeral UDP/TCP source port, pinning that
// local port via exitClient.SetProbePortExit before any packet is sent, and
// clearing the override once the exchange completes.
type ExitDNSExchange struct {
	ec           *exitClient
	timeout      time.Duration
	bindIPv4     net.IP
	bindIPv6     net.IP
	dialControl  func(network, address string, c syscall.RawConn) error
	listenPacket func(network, address string) (net.PacketConn, error)
	listenTCP    func(network string, laddr *net.TCPAddr) (net.Listener, error)
	dialTCP      func(ctx context.Context, network string, laddr *net.TCPAddr, address string, timeout time.Duration, control func(string, string, syscall.RawConn) error) (net.Conn, error)
}

// ExitDNSOption configures optional behavior on ExitDNSExchange.
type ExitDNSOption func(*ExitDNSExchange)

// WithExitDNSTimeout overrides the per-upstream exchange timeout.
func WithExitDNSTimeout(d time.Duration) ExitDNSOption {
	return func(ex *ExitDNSExchange) {
		if d > 0 {
			ex.timeout = d
		}
	}
}

// WithExitDNSDialer inherits Timeout, LocalAddr IP, and Control hooks from d.
func WithExitDNSDialer(d *net.Dialer) ExitDNSOption {
	return func(ex *ExitDNSExchange) {
		if d == nil {
			return
		}
		if d.Timeout > 0 {
			ex.timeout = d.Timeout
		}
		if d.Control != nil {
			ex.dialControl = d.Control
		}
		if ip := extractAddrIP(d.LocalAddr); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				ex.bindIPv4 = ip4
			} else {
				ex.bindIPv6 = ip
			}
		}
	}
}

func extractAddrIP(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.UDPAddr:
		return v.IP
	case *net.TCPAddr:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

// NewExitDNSExchange constructs a reusable desktop ExitDNSExchange.
func NewExitDNSExchange(ec *exitClient, opts ...ExitDNSOption) *ExitDNSExchange {
	ex := &ExitDNSExchange{
		ec:       ec,
		timeout:  meshDNSUpstreamTimeout,
		bindIPv4: net.IPv4zero,
		bindIPv6: net.IPv6zero,
		listenPacket: func(network, address string) (net.PacketConn, error) {
			return net.ListenPacket(network, address)
		},
		listenTCP: func(network string, laddr *net.TCPAddr) (net.Listener, error) {
			return net.ListenTCP(network, laddr)
		},
		dialTCP: defaultExitDNSDialTCP,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(ex)
		}
	}
	return ex
}

// NewExitAwareDNSExchange returns an UpstreamExchange callback compatible with
// MeshDNSOptions.UpstreamExchange that routes targetExit queries through
// exitClient.SetProbePortExit and falls back to normal upstream exchange when
// targetExit is invalid.
func NewExitAwareDNSExchange(ec *exitClient, opts ...ExitDNSOption) func(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
	ex := NewExitDNSExchange(ec, opts...)
	return ex.Exchange
}

func defaultExitDNSDialTCP(
	ctx context.Context,
	network string,
	laddr *net.TCPAddr,
	address string,
	timeout time.Duration,
	control func(string, string, syscall.RawConn) error,
) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   timeout,
		LocalAddr: laddr,
		Control:   control,
	}
	return d.DialContext(ctx, network, address)
}

// Exchange sends req to the configured upstreams. When targetExit is valid, each
// upstream attempt pins its ephemeral source port to targetExit via
// exitClient.SetProbePortExit so desktop TUN routing forwards the DNS query
// through targetExit (under both default_action=exit and default_action=direct),
// and always clears the probe port override on completion.
func (ex *ExitDNSExchange) Exchange(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
	if req == nil {
		return nil, errors.New("mesh_dns: nil DNS request")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(upstreams) == 0 {
		return nil, errors.New("no upstream DNS servers configured")
	}

	targetExit = targetExit.Unmap()
	if !targetExit.IsValid() {
		var dialControl func(string, string, syscall.RawConn) error
		if ex != nil {
			dialControl = ex.dialControl
		}
		return exchangeMeshDNSUpstreamsWithDialControl(ctx, req, upstreams, dialControl)
	}
	if targetExit.IsUnspecified() || targetExit.Is4In6() {
		return nil, fmt.Errorf("mesh_dns: invalid target exit address %s", targetExit)
	}
	if ex == nil || ex.ec == nil {
		return nil, fmt.Errorf("mesh_dns: exit-routed DNS exchange requires an active exit_client (targetExit=%s)", targetExit)
	}
	if ex.ec.isSelfFn != nil && ex.ec.isSelfFn(targetExit) {
		return nil, fmt.Errorf("mesh_dns: exit_ip %s matches node own overlay address", targetExit)
	}

	var lastErr error
	for _, upstream := range upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ap, err := netip.ParseAddrPort(strings.TrimSpace(upstream))
		if err != nil || !ap.Addr().IsValid() || ap.Addr().IsUnspecified() || ap.Addr().Is4In6() || ap.Port() == 0 {
			lastErr = fmt.Errorf("invalid upstream address %q", upstream)
			continue
		}

		resp, err := ex.exchangeUDP(ctx, req, targetExit, ap)
		if err == nil && resp != nil && resp.Truncated {
			tcpResp, tcpErr := ex.exchangeTCP(ctx, req, targetExit, ap)
			if tcpErr == nil && tcpResp != nil {
				return tcpResp, nil
			}
			lastErr = tcpErr
			continue
		}
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("all exit-routed upstream DNS servers failed")
	}
	return nil, lastErr
}

func (ex *ExitDNSExchange) bindIPForAddr(ip netip.Addr) net.IP {
	if ip.Is6() {
		if len(ex.bindIPv6) > 0 {
			return ex.bindIPv6
		}
		return net.IPv6zero
	}
	if len(ex.bindIPv4) > 0 {
		return ex.bindIPv4
	}
	return net.IPv4zero
}

func (ex *ExitDNSExchange) effectiveTimeout() time.Duration {
	if ex != nil && ex.timeout > 0 {
		return ex.timeout
	}
	return meshDNSUpstreamTimeout
}

func (ex *ExitDNSExchange) exchangeUDP(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstream netip.AddrPort) (*dns.Msg, error) {
	network := "udp4"
	if upstream.Addr().Is6() {
		network = "udp6"
	}
	bindAddr := net.JoinHostPort(ex.bindIPForAddr(upstream.Addr()).String(), "0")
	pc, err := ex.listenPacket(network, bindAddr)
	if err != nil {
		return nil, err
	}

	localPort, ok := packetConnPort(pc)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("mesh_dns: unable to determine bound UDP port from %v", pc.LocalAddr())
	}

	ex.ec.SetProbePortExit(localPort, targetExit)
	defer func() {
		_ = pc.Close()
		ex.ec.ClearProbePortExit(localPort)
	}()

	raddr := net.UDPAddrFromAddrPort(upstream)
	return exchangeMeshDNSOnPacketConn(ctx, pc, raddr, req, ex.effectiveTimeout())
}

func (ex *ExitDNSExchange) exchangeTCP(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstream netip.AddrPort) (*dns.Msg, error) {
	network := "tcp4"
	if upstream.Addr().Is6() {
		network = "tcp6"
	}
	bindIP := ex.bindIPForAddr(upstream.Addr())
	targetStr := upstream.String()
	timeout := ex.effectiveTimeout()

	var lastErr error
	for attempt := range exitDNSBindRetryLimit {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ln, err := ex.listenTCP(network, &net.TCPAddr{IP: bindIP, Port: 0})
		if err != nil {
			return nil, err
		}
		localPort, ok := listenerPort(ln)
		if !ok {
			_ = ln.Close()
			return nil, fmt.Errorf("mesh_dns: unable to determine bound TCP port from %v", ln.Addr())
		}

		// Register the probe port override before releasing the reservation socket
		// and dialing so the initial TCP SYN is pinned to targetExit.
		ex.ec.SetProbePortExit(localPort, targetExit)
		_ = ln.Close()

		laddr := &net.TCPAddr{IP: bindIP, Port: int(localPort)}
		conn, err := ex.dialTCP(ctx, network, laddr, targetStr, timeout, ex.dialControl)
		if err != nil {
			ex.ec.ClearProbePortExit(localPort)
			lastErr = err
			if errors.Is(err, syscall.EADDRINUSE) && attempt+1 < exitDNSBindRetryLimit {
				continue
			}
			return nil, err
		}

		resp, exErr := exchangeTCPConnWithProbeCleanup(ctx, conn, req, timeout, ex.ec, localPort)
		if exErr == nil && resp != nil {
			return resp, nil
		}
		return nil, exErr
	}
	return nil, lastErr
}

func exchangeTCPConnWithProbeCleanup(
	ctx context.Context,
	conn net.Conn,
	req *dns.Msg,
	timeout time.Duration,
	ec *exitClient,
	localPort uint16,
) (*dns.Msg, error) {
	defer func() {
		_ = conn.Close()
		ec.ClearProbePortExit(localPort)
	}()
	return exchangeMeshDNSOnNetConn(ctx, conn, req, timeout)
}

func packetConnPort(pc net.PacketConn) (uint16, bool) {
	if pc == nil {
		return 0, false
	}
	ua, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok || ua.Port <= 0 || ua.Port > 65535 {
		return 0, false
	}
	return uint16(ua.Port), true
}

func listenerPort(ln net.Listener) (uint16, bool) {
	if ln == nil {
		return 0, false
	}
	ta, ok := ln.Addr().(*net.TCPAddr)
	if !ok || ta.Port <= 0 || ta.Port > 65535 {
		return 0, false
	}
	return uint16(ta.Port), true
}

func exchangeMeshDNSOnPacketConn(
	ctx context.Context,
	pc net.PacketConn,
	raddr *net.UDPAddr,
	req *dns.Msg,
	timeout time.Duration,
) (*dns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = pc.SetDeadline(deadline)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = pc.SetDeadline(time.Now())
	})
	defer stopCancel()

	if _, err := pc.WriteTo(wire, raddr); err != nil {
		return nil, err
	}

	bufSize := 4096
	if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > bufSize {
		bufSize = int(opt.UDPSize())
	}
	buf := make([]byte, bufSize)

	expectedIP, _ := netip.AddrFromSlice(raddr.IP)
	expectedIP = expectedIP.Unmap()

	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		fromUDP, ok := from.(*net.UDPAddr)
		if !ok || fromUDP.Port != raddr.Port {
			continue
		}
		fromIP, ok := netip.AddrFromSlice(fromUDP.IP)
		if !ok || fromIP.Unmap() != expectedIP {
			continue
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(buf[:n]); err != nil {
			continue
		}
		if resp.Id == req.Id {
			return resp, nil
		}
	}
}

func exchangeMeshDNSOnNetConn(ctx context.Context, conn net.Conn, req *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	udpSz := uint16(4096)
	if opt := req.IsEdns0(); opt != nil && opt.UDPSize() > udpSz {
		udpSz = opt.UDPSize()
	}
	co := &dns.Conn{Conn: conn, UDPSize: udpSz}
	if err := co.WriteMsg(req); err != nil {
		return nil, err
	}
	for {
		resp, err := co.ReadMsg()
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.Id == req.Id {
			return resp, nil
		}
	}
}
