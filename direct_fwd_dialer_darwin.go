//go:build darwin && !ios

package nebula

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/slackhq/nebula/overlay"
	"golang.org/x/sys/unix"
)

const (
	darwinNetstatTimeout      = 2 * time.Second
	darwinLazyRefreshInterval = 2 * time.Second
)

type darwinUnderlayDialer struct {
	l          *slog.Logger
	excludeDev string
	runCmd     func(name string, args ...string) (string, error)
	ifaceIndex func(name string) (int32, error)
	nowFn      func() time.Time

	ifIndex4 atomic.Int32
	ifIndex6 atomic.Int32

	refreshMu     sync.Mutex
	lastRefreshNs atomic.Int64

	closed    atomic.Bool
	closeOnce sync.Once
}

func newDirectUnderlayDialer(l *slog.Logger, dev overlay.Device, _ []netip.Prefix, _ directUnderlayConfig) (directUnderlayDialer, error) {
	excludeDev := ""
	if dev != nil {
		excludeDev = dev.Name()
	}
	d := &darwinUnderlayDialer{
		l:          l,
		excludeDev: excludeDev,
		runCmd:     execDarwinNetstat,
		ifaceIndex: lookupDarwinIfaceIndex,
	}
	d.refresh()
	return d, nil
}

func (d *darwinUnderlayDialer) DialControl(network, address string, c syscall.RawConn) error {
	if d == nil || d.closed.Load() || c == nil {
		return nil
	}
	isV4 := isIPv4NetworkAddress(network, address)
	var idx int
	if isV4 {
		idx = int(d.ifIndex4.Load())
	} else {
		idx = int(d.ifIndex6.Load())
	}
	if idx <= 0 {
		d.maybeLazyRefresh()
		if isV4 {
			idx = int(d.ifIndex4.Load())
		} else {
			idx = int(d.ifIndex6.Load())
		}
		if idx <= 0 {
			return nil
		}
	}

	var sockErr error
	if err := c.Control(func(fd uintptr) {
		if isV4 {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
		} else {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
		}
	}); err != nil {
		return err
	}
	return sockErr
}

func (d *darwinUnderlayDialer) NotifyRebind() {
	if d == nil || d.closed.Load() {
		return
	}
	d.refresh()
}

func (d *darwinUnderlayDialer) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		d.ifIndex4.Store(0)
		d.ifIndex6.Store(0)
	})
	return nil
}

func (d *darwinUnderlayDialer) now() time.Time {
	if d.nowFn != nil {
		return d.nowFn()
	}
	return time.Now()
}

func (d *darwinUnderlayDialer) maybeLazyRefresh() {
	if d == nil || d.closed.Load() {
		return
	}
	nowNs := d.now().UnixNano()
	if prev := d.lastRefreshNs.Load(); prev != 0 && nowNs-prev < int64(darwinLazyRefreshInterval) {
		return
	}
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()
	if d.closed.Load() {
		return
	}
	nowNs = d.now().UnixNano()
	if prev := d.lastRefreshNs.Load(); prev != 0 && nowNs-prev < int64(darwinLazyRefreshInterval) {
		return
	}
	d.refreshLocked()
}

func (d *darwinUnderlayDialer) refresh() {
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()
	d.refreshLocked()
}

func (d *darwinUnderlayDialer) refreshLocked() {
	if d.closed.Load() {
		return
	}
	d.lastRefreshNs.Store(d.now().UnixNano())
	idx4 := d.discoverDefaultIfIndex("inet")
	idx6 := d.discoverDefaultIfIndex("inet6")
	d.ifIndex4.Store(idx4)
	d.ifIndex6.Store(idx6)
	if d.l != nil {
		d.l.Debug("Refreshed macOS direct underlay interfaces", "excludeDev", d.excludeDev, "ifIndex4", idx4, "ifIndex6", idx6)
	}
}

func (d *darwinUnderlayDialer) discoverDefaultIfIndex(family string) int32 {
	if d.runCmd == nil || d.ifaceIndex == nil {
		return 0
	}
	out, err := d.runCmd("netstat", "-rn", "-f", family)
	if err != nil {
		if d.l != nil {
			d.l.Warn("Failed to query macOS routing table for direct underlay discovery", "family", family, "error", err)
		}
		return 0
	}
	iface := parseDarwinDefaultIface(out, d.excludeDev)
	if iface == "" {
		return 0
	}
	idx, err := d.ifaceIndex(iface)
	if err != nil {
		if d.l != nil {
			d.l.Warn("Failed to resolve macOS direct underlay interface index", "family", family, "iface", iface, "error", err)
		}
		return 0
	}
	return idx
}

// parseDarwinDefaultIface extracts the preferred physical default-route
// interface name from `netstat -rn -f inet` or `netstat -rn -f inet6` output.
// It excludes loopback, TUN interfaces, excludeDev, link-local (`link#`)
// gateways, and non-gateway routes, preferring non-IFSCOPE global physical
// default routes and falling back to IFSCOPE (`I`-flagged) physical default
// routes only when no non-excluded global default route exists.
func parseDarwinDefaultIface(out string, excludeDev string) string {
	var firstIfscope string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fields[0] != "default" {
			continue
		}
		gateway := fields[1]
		flags := fields[2]
		iface := fields[3]
		if strings.HasPrefix(gateway, "link#") || !strings.Contains(flags, "G") {
			continue
		}
		if strings.ContainsAny(flags, "RB") {
			continue
		}
		if isExcludedDarwinUnderlayIface(iface, excludeDev) {
			continue
		}
		if !strings.Contains(flags, "I") {
			return iface
		}
		if firstIfscope == "" {
			firstIfscope = iface
		}
	}
	return firstIfscope
}

func isExcludedDarwinUnderlayIface(iface, excludeDev string) bool {
	if iface == "" {
		return true
	}
	if excludeDev != "" && iface == excludeDev {
		return true
	}
	return strings.HasPrefix(iface, "lo") ||
		strings.HasPrefix(iface, "utun") ||
		strings.HasPrefix(iface, "tun")
}

func isIPv4NetworkAddress(network, address string) bool {
	if strings.HasPrefix(network, "ip4") || strings.HasSuffix(network, "4") {
		return true
	}
	if strings.Contains(network, "6") {
		return false
	}
	return isIPv4Addr(address)
}

func isIPv4Addr(address string) bool {
	if address == "" {
		return false
	}
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	} else {
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Is4() || addr.Is4In6()
}

func execDarwinNetstat(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinNetstatTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

func lookupDarwinIfaceIndex(name string) (int32, error) {
	if name == "" {
		return 0, nil
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	if ifi.Flags&net.FlagLoopback != 0 || ifi.Index <= 0 {
		return 0, nil
	}
	return int32(ifi.Index), nil
}

func newMeshDNSDirectExchange(l *slog.Logger, ifce *Interface) (
	exchangeFn func(ctx context.Context, req *dns.Msg, upstreams []string) (*dns.Msg, error),
	rebindFn func(),
	closeFn func(),
) {
	var (
		dialer directUnderlayDialer
		owned  bool
	)
	if ifce != nil && ifce.directFwd != nil && ifce.directFwd.underlayDialer != nil {
		dialer = ifce.directFwd.underlayDialer
	} else {
		var dev overlay.Device
		if ifce != nil {
			dev = ifce.inside
		}
		d, err := newDirectUnderlayDialer(l, dev, nil, directUnderlayConfig{})
		if err != nil {
			if l != nil {
				l.Warn("Failed to create macOS underlay dialer for mesh_dns direct exchange", "error", err)
			}
			return nil, nil, nil
		}
		dialer = d
		owned = true
	}
	if dialer == nil {
		return nil, nil, nil
	}
	exchangeFn = func(ctx context.Context, req *dns.Msg, upstreams []string) (*dns.Msg, error) {
		return exchangeMeshDNSUpstreamsWithDialControl(ctx, req, upstreams, dialer.DialControl)
	}
	if owned || ifce == nil || !ifce.ownsDirectFwd {
		rebindFn = dialer.NotifyRebind
	}
	if owned {
		closeFn = func() { _ = dialer.Close() }
	}
	return exchangeFn, rebindFn, closeFn
}
