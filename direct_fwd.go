package nebula

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"syscall"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/overlay"
)

type directUnderlayConfig struct {
	Fwmark   uint32
	WANTable int
}

type directUnderlayDialer interface {
	DialControl(network, address string, c syscall.RawConn) error
	NotifyRebind()
	Close() error
}

// DirectForwarderOptions configures a userspace DirectForwarder backed by an
// embedded gVisor netstack (exitNat in Direct mode).
type DirectForwarderOptions struct {
	Logger         *slog.Logger
	VPNNetworks    []netip.Prefix
	FallbackMTU    int
	MaxTCPConns    int
	MaxUDPSessions int
	MaxInFlight    int
	ChannelSize    int
	MetricsPrefix  string
	DisableMetrics bool
	DialControl    func(network, address string, c syscall.RawConn) error // explicit override (e.g. Android ProtectSocket)
	SendReply      func(dstVpnIP netip.Addr, raw []byte)
	Device         overlay.Device // optional, for OS underlay dialer discovery
	UnderlayCfg    directUnderlayConfig
}

// DirectForwarder terminates direct-routed outbound client packets in a local
// userspace netstack and proxies them over host underlay sockets, avoiding
// kernel route/NAT conflicts when exit_client.direct_mode is "userspace".
type DirectForwarder struct {
	nat            *exitNat
	underlayDialer directUnderlayDialer
	closeOnce      sync.Once
	closeErr       error
}

// NewDirectForwarder constructs a DirectForwarder and starts its netstack egress
// loop. Call Close to tear down active sessions and release resources.
func NewDirectForwarder(opts DirectForwarderOptions) (*DirectForwarder, error) {
	if opts.SendReply == nil {
		return nil, errors.New("direct_fwd sendReply callback is nil")
	}

	dialControl := opts.DialControl
	var underlayDialer directUnderlayDialer
	if dialControl == nil && opts.Device != nil {
		var err error
		underlayDialer, err = newDirectUnderlayDialer(opts.Logger, opts.Device, opts.VPNNetworks, opts.UnderlayCfg)
		if err != nil {
			return nil, err
		}
		if underlayDialer != nil {
			dialControl = underlayDialer.DialControl
		}
	}

	var vpnTable *bart.Lite
	if len(opts.VPNNetworks) > 0 {
		vpnTable = new(bart.Lite)
		for _, p := range opts.VPNNetworks {
			if p.IsValid() {
				vpnTable.Insert(p.Masked())
			}
		}
	}

	maxTCP := opts.MaxTCPConns
	if maxTCP <= 0 {
		maxTCP = defaultExitNatMaxTCPConns
	}
	maxUDP := opts.MaxUDPSessions
	if maxUDP <= 0 {
		maxUDP = defaultExitNatMaxUDPSessions
	}
	pol := &exitNatPolicy{
		maxTCPConns:    maxTCP,
		maxUDPSessions: maxUDP,
		tcpDialTimeout: defaultExitNatTCPDialTimeout,
		tcpIdleTimeout: defaultExitNatTCPIdleTimeout,
		udpIdleTimeout: defaultExitNatUDPIdleTimeout,
		icmpEnabled:    true,
		denyTable:      exitNatDefaultDenyTable,
	}

	var mtuProvider overlay.MTUProvider
	if opts.Device != nil {
		mtuProvider, _ = opts.Device.(overlay.MTUProvider)
	}

	nat, err := newExitNat(context.Background(), exitNatOptions{
		Policy:             pol,
		VpnNetworks:        vpnTable,
		MTUProvider:        mtuProvider,
		FallbackMTU:        opts.FallbackMTU,
		SendReply:          opts.SendReply,
		Logger:             opts.Logger,
		Direct:             true,
		MetricsPrefix:      opts.MetricsPrefix,
		DisableMetrics:     opts.DisableMetrics,
		DisableClientStats: true,
		DialControl:        dialControl,
		MaxInFlight:        opts.MaxInFlight,
		ChannelSize:        opts.ChannelSize,
	})
	if err != nil {
		if underlayDialer != nil {
			_ = underlayDialer.Close()
		}
		return nil, err
	}

	return &DirectForwarder{
		nat:            nat,
		underlayDialer: underlayDialer,
	}, nil
}

// HandlePacket injects one raw outbound IPv4 or IPv6 datagram into the direct
// userspace forwarder.
func (d *DirectForwarder) HandlePacket(raw []byte) {
	if d == nil || d.nat == nil || len(raw) < 1 {
		return
	}
	var src, dst netip.Addr
	var okSrc, okDst bool
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < exitNatIPv4MinHdrLen {
			return
		}
		src, okSrc = netip.AddrFromSlice(raw[12:16])
		dst, okDst = netip.AddrFromSlice(raw[16:20])
	case 6:
		if len(raw) < exitNatIPv6HdrLen {
			return
		}
		src, okSrc = netip.AddrFromSlice(raw[8:24])
		dst, okDst = netip.AddrFromSlice(raw[24:40])
	default:
		return
	}
	if !okSrc || !okDst {
		return
	}
	d.nat.HandleInbound(raw, src, dst)
}

// NotifyRebind refreshes the underlay dialer and aborts active direct sessions
// after a local network or uplink change.
func (d *DirectForwarder) NotifyRebind() {
	if d == nil {
		return
	}
	if d.underlayDialer != nil {
		d.underlayDialer.NotifyRebind()
	}
	if d.nat != nil {
		d.nat.NotifyRebind()
	}
}

// AbortMatching aborts active direct sessions whose destination IP satisfies pred.
func (d *DirectForwarder) AbortMatching(pred func(netip.Addr) bool) {
	if d == nil || d.nat == nil || pred == nil {
		return
	}
	d.nat.AbortMatching(pred)
}

// AbortPrefixes aborts active direct sessions whose destination IP falls inside
// any prefix in prefixes (used on direct -> via transitions).
func (d *DirectForwarder) AbortPrefixes(prefixes []netip.Prefix) {
	if d == nil || d.nat == nil || len(prefixes) == 0 {
		return
	}
	tbl := new(bart.Lite)
	inserted := 0
	for _, p := range prefixes {
		if p.IsValid() {
			tbl.Insert(p.Masked())
			inserted++
		}
	}
	if inserted == 0 {
		return
	}
	d.AbortMatching(tbl.Contains)
}

// Status returns a snapshot of the direct forwarder's userspace netstack state
// and traffic counters, or nil when inactive.
func (d *DirectForwarder) Status() *statusExitNat {
	if d == nil || d.nat == nil {
		return nil
	}
	return d.nat.Status()
}

// Close tears down active sessions, stops the netstack, and closes the underlay
// dialer. It is safe to call multiple times.
func (d *DirectForwarder) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		var errs []error
		if d.nat != nil {
			if err := d.nat.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if d.underlayDialer != nil {
			if err := d.underlayDialer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		d.closeErr = errors.Join(errs...)
	})
	return d.closeErr
}
