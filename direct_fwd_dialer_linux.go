//go:build linux && !android

package nebula

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/slackhq/nebula/overlay"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	defaultDirectFwdFwmark   uint32                = 0x5182
	defaultDirectFwdWANTable int                   = 5182
	directFwdRulePriority    int                   = 5182
	directFwdRouteProtocol   netlink.RouteProtocol = 197
	defaultProcSysRoot       string                = "/proc/sys"
	directFwdRouteUpdateBuf  int                   = 256
	directFwdDumpRetries     int                   = 3
)

type linuxUnderlayDialer struct {
	l           *slog.Logger
	tunName     string
	vpnNets     []netip.Prefix
	fwmark      uint32
	wanTable    int
	procSysRoot string

	ctx     context.Context
	cancel  context.CancelFunc
	subDone chan struct{}
	syncCh  chan struct{}
	wg      sync.WaitGroup

	syncMu         sync.Mutex
	rules          []*netlink.Rule
	warnedRPF      map[string]struct{}
	policyDisabled atomic.Bool

	closeOnce sync.Once
	closeErr  error
}

func newDirectUnderlayDialer(l *slog.Logger, dev overlay.Device, vpnNets []netip.Prefix, cfg directUnderlayConfig) (directUnderlayDialer, error) {
	if l == nil {
		l = slog.New(slog.DiscardHandler)
	}

	fwmark := cfg.Fwmark
	if fwmark == 0 {
		fwmark = defaultDirectFwdFwmark
	}
	wanTable := cfg.WANTable
	if wanTable == 0 {
		wanTable = defaultDirectFwdWANTable
	}
	if wanTable <= 0 || wanTable == unix.RT_TABLE_MAIN || wanTable == unix.RT_TABLE_LOCAL || wanTable == unix.RT_TABLE_DEFAULT {
		return nil, fmt.Errorf("direct_fwd: invalid wan routing table %d", wanTable)
	}

	var tunName string
	if dev != nil {
		tunName = dev.Name()
	}

	ctx, cancel := context.WithCancel(context.Background())
	d := &linuxUnderlayDialer{
		l:           l,
		tunName:     tunName,
		vpnNets:     normalizeVPNPrefixes(vpnNets),
		fwmark:      fwmark,
		wanTable:    wanTable,
		procSysRoot: defaultProcSysRoot,
		ctx:         ctx,
		cancel:      cancel,
		syncCh:      make(chan struct{}, 1),
		warnedRPF:   make(map[string]struct{}),
	}

	if err := d.setupPolicyRouting(); err != nil {
		if isNetlinkPermissionErr(err) {
			_ = d.cleanup()
			d.policyDisabled.Store(true)
			d.l.Warn("Insufficient privileges to configure direct_fwd policy routing; continuing without WAN table/rules",
				"fwmark", fmt.Sprintf("%#x", d.fwmark),
				"wan_table", d.wanTable,
				"error", err,
			)
			return d, nil
		}
		_ = d.cleanup()
		cancel()
		return nil, err
	}

	d.startWatchers()
	return d, nil
}

func (d *linuxUnderlayDialer) DialControl(_, _ string, c syscall.RawConn) error {
	if d == nil || d.fwmark == 0 || d.policyDisabled.Load() {
		return nil
	}
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(int32(d.fwmark)))
	}); err != nil {
		return err
	}
	if sockErr != nil {
		return fmt.Errorf("direct_fwd setsockopt SO_MARK %#x: %w", d.fwmark, sockErr)
	}
	return nil
}

func (d *linuxUnderlayDialer) NotifyRebind() {
	if d == nil || d.policyDisabled.Load() {
		return
	}
	d.triggerSync()
}

func (d *linuxUnderlayDialer) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		d.cancel()
		if d.subDone != nil {
			close(d.subDone)
		}
		d.wg.Wait()
		if !d.policyDisabled.Load() {
			d.closeErr = d.cleanup()
		}
	})
	return d.closeErr
}

func (d *linuxUnderlayDialer) triggerSync() {
	if d.ctx.Err() != nil {
		return
	}
	select {
	case d.syncCh <- struct{}{}:
	default:
	}
}

func (d *linuxUnderlayDialer) setupPolicyRouting() error {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()

	// Clean up stale routes and rules left behind by any previous crash first.
	if err := d.cleanupRoutesLocked(); err != nil {
		return err
	}
	if err := d.cleanupStaleRulesLocked(); err != nil {
		return err
	}

	if err := d.syncRoutesLocked(); err != nil {
		return err
	}
	return d.installRulesLocked()
}

func (d *linuxUnderlayDialer) syncRoutes() {
	if d.policyDisabled.Load() {
		return
	}
	d.syncMu.Lock()
	defer d.syncMu.Unlock()

	if err := d.syncRoutesLocked(); err != nil {
		d.l.Warn("Failed to sync direct_fwd WAN routing table", "wan_table", d.wanTable, "error", err)
	}
}

func (d *linuxUnderlayDialer) syncRoutesLocked() error {
	links, err := listLinksMap()
	if err != nil {
		return fmt.Errorf("direct_fwd list links: %w", err)
	}

	mainRoutes, err := listMainRoutes()
	if err != nil {
		return fmt.Errorf("direct_fwd list main routes: %w", err)
	}

	desired, ifaces := filterUnderlayRoutes(mainRoutes, links, d.tunName, d.vpnNets, d.wanTable)
	d.applyLooseRPFilters(ifaces)

	existing, err := d.listWANRoutesLocked()
	if err != nil {
		return fmt.Errorf("direct_fwd list wan table %d routes: %w", d.wanTable, err)
	}

	for i := range desired {
		if containsEquivalentRoute(existing, desired[i]) {
			continue
		}
		if err := netlink.RouteReplace(&desired[i]); err != nil {
			if isIPv6UnsupportedErr(err) && routeFamily(desired[i]) == netlink.FAMILY_V6 {
				continue
			}
			return fmt.Errorf("direct_fwd replace route in table %d: %w", d.wanTable, err)
		}
	}

	for i := range existing {
		if containsEquivalentRoute(desired, existing[i]) {
			continue
		}
		if err := netlink.RouteDel(&existing[i]); err != nil && !isNotFoundErr(err) {
			return fmt.Errorf("direct_fwd delete stale route from table %d: %w", d.wanTable, err)
		}
	}

	return nil
}

func (d *linuxUnderlayDialer) installRulesLocked() error {
	families := []int{netlink.FAMILY_V4, netlink.FAMILY_V6}
	for _, fam := range families {
		rule := buildDirectFwdRule(fam, d.fwmark, d.wanTable, directFwdRulePriority)
		if err := netlink.RuleAdd(rule); err != nil {
			if errors.Is(err, unix.EEXIST) {
				// Stale duplicate not caught earlier; delete matching rule and retry once.
				_ = netlink.RuleDel(rule)
				err = netlink.RuleAdd(rule)
			}
			if err != nil {
				if fam == netlink.FAMILY_V6 && isIPv6UnsupportedErr(err) {
					d.l.Debug("IPv6 netlink unavailable for direct_fwd rule; skipping IPv6", "error", err)
					continue
				}
				return fmt.Errorf("direct_fwd add rule family %d: %w", fam, err)
			}
		}
		d.rules = append(d.rules, rule)
	}
	return nil
}

func (d *linuxUnderlayDialer) cleanup() error {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()

	var errs []error
	for _, r := range d.rules {
		if err := netlink.RuleDel(r); err != nil && !isNotFoundErr(err) {
			errs = append(errs, fmt.Errorf("direct_fwd delete rule family %d: %w", r.Family, err))
		}
	}
	d.rules = nil

	if err := d.cleanupRoutesLocked(); err != nil && !isNotFoundErr(err) && !isNetlinkPermissionErr(err) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (d *linuxUnderlayDialer) cleanupStaleRulesLocked() error {
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		filter := buildDirectFwdRule(fam, d.fwmark, d.wanTable, directFwdRulePriority)
		mask := netlink.RT_FILTER_TABLE | netlink.RT_FILTER_MARK | netlink.RT_FILTER_PRIORITY
		existing, err := listRulesWithRetry(fam, filter, mask)
		if err != nil {
			if fam == netlink.FAMILY_V6 && isIPv6UnsupportedErr(err) {
				continue
			}
			return fmt.Errorf("direct_fwd list rules family %d: %w", fam, err)
		}
		for i := range existing {
			r := existing[i]
			if err := netlink.RuleDel(&r); err != nil && !isNotFoundErr(err) {
				return fmt.Errorf("direct_fwd delete stale rule family %d: %w", fam, err)
			}
		}
	}
	return nil
}

func (d *linuxUnderlayDialer) cleanupRoutesLocked() error {
	existing, err := d.listWANRoutesLocked()
	if err != nil {
		return err
	}
	for i := range existing {
		if err := netlink.RouteDel(&existing[i]); err != nil && !isNotFoundErr(err) {
			return fmt.Errorf("direct_fwd delete route from table %d: %w", d.wanTable, err)
		}
	}
	return nil
}

func (d *linuxUnderlayDialer) listWANRoutesLocked() ([]netlink.Route, error) {
	var out []netlink.Route
	filter := &netlink.Route{Table: d.wanTable}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := listRoutesWithRetry(fam, filter, netlink.RT_FILTER_TABLE)
		if err != nil {
			if fam == netlink.FAMILY_V6 && isIPv6UnsupportedErr(err) {
				continue
			}
			return nil, err
		}
		for i := range routes {
			if routes[i].Protocol == directFwdRouteProtocol {
				if routes[i].Family == 0 {
					routes[i].Family = fam
				}
				out = append(out, routes[i])
			}
		}
	}
	return out, nil
}

func (d *linuxUnderlayDialer) startWatchers() {
	d.subDone = make(chan struct{})

	d.wg.Add(1)
	go d.syncLoop()

	rch := make(chan netlink.RouteUpdate, directFwdRouteUpdateBuf)
	routeOpts := netlink.RouteSubscribeOptions{
		ErrorCallback: func(err error) {
			if d.ctx.Err() != nil {
				return
			}
			d.l.Warn("Netlink route subscription error in direct_fwd", "error", err)
		},
	}
	if err := netlink.RouteSubscribeWithOptions(rch, d.subDone, routeOpts); err != nil {
		d.l.Warn("Failed to subscribe to netlink route updates for direct_fwd; relying on NotifyRebind", "error", err)
	} else {
		d.wg.Add(1)
		go d.watchRoutes(rch)
	}

	lch := make(chan netlink.LinkUpdate, directFwdRouteUpdateBuf)
	linkOpts := netlink.LinkSubscribeOptions{
		ErrorCallback: func(err error) {
			if d.ctx.Err() != nil {
				return
			}
			d.l.Warn("Netlink link subscription error in direct_fwd", "error", err)
		},
	}
	if err := netlink.LinkSubscribeWithOptions(lch, d.subDone, linkOpts); err != nil {
		d.l.Warn("Failed to subscribe to netlink link updates for direct_fwd", "error", err)
	} else {
		d.wg.Add(1)
		go d.watchLinks(lch)
	}
}

func (d *linuxUnderlayDialer) syncLoop() {
	defer d.wg.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-d.syncCh:
			if d.ctx.Err() != nil {
				return
			}
			d.syncRoutes()
		}
	}
}

func (d *linuxUnderlayDialer) watchRoutes(rch <-chan netlink.RouteUpdate) {
	defer d.wg.Done()
	for {
		select {
		case u, ok := <-rch:
			if !ok {
				return
			}
			trigger := shouldTriggerResyncForRoute(u, d.wanTable)
			// Drain queued route updates so bursts coalesce into one re-sync.
		drain:
			for {
				select {
				case u2, ok2 := <-rch:
					if !ok2 {
						if trigger {
							d.triggerSync()
						}
						return
					}
					if shouldTriggerResyncForRoute(u2, d.wanTable) {
						trigger = true
					}
				default:
					break drain
				}
			}
			if trigger {
				d.triggerSync()
			}
		case <-d.ctx.Done():
			for range rch {
			}
			return
		}
	}
}

func (d *linuxUnderlayDialer) watchLinks(lch <-chan netlink.LinkUpdate) {
	defer d.wg.Done()
	for {
		select {
		case u, ok := <-lch:
			if !ok {
				return
			}
			trigger := shouldTriggerResyncForLink(u, d.tunName)
		drain:
			for {
				select {
				case u2, ok2 := <-lch:
					if !ok2 {
						if trigger {
							d.triggerSync()
						}
						return
					}
					if shouldTriggerResyncForLink(u2, d.tunName) {
						trigger = true
					}
				default:
					break drain
				}
			}
			if trigger {
				d.triggerSync()
			}
		case <-d.ctx.Done():
			for range lch {
			}
			return
		}
	}
}

func (d *linuxUnderlayDialer) applyLooseRPFilters(ifaces []string) {
	for _, iface := range ifaces {
		changed, err := ensureLooseRPFilter(d.procSysRoot, iface)
		if err != nil {
			if _, warned := d.warnedRPF[iface]; !warned {
				d.warnedRPF[iface] = struct{}{}
				d.l.Warn("Failed to set loose rp_filter for direct_fwd underlay interface; continuing",
					"iface", iface,
					"error", err,
				)
			}
			continue
		}
		if changed {
			d.l.Info("Enabled loose rp_filter for direct_fwd underlay interface", "iface", iface, "rp_filter", 2)
		}
	}
}

func buildDirectFwdRule(family int, fwmark uint32, wanTable, priority int) *netlink.Rule {
	r := netlink.NewRule()
	r.Family = family
	r.Mark = fwmark
	mask := uint32(0xffffffff)
	r.Mask = &mask
	r.Table = wanTable
	r.Priority = priority
	return r
}

func shouldTriggerResyncForRoute(u netlink.RouteUpdate, wanTable int) bool {
	if u.Table == wanTable || u.Protocol == directFwdRouteProtocol {
		return false
	}
	return u.Table == unix.RT_TABLE_MAIN || u.Table == unix.RT_TABLE_UNSPEC
}

func shouldTriggerResyncForLink(u netlink.LinkUpdate, tunName string) bool {
	if u.Link == nil || u.Attrs() == nil {
		return true
	}
	attrs := u.Attrs()
	if tunName != "" && attrs.Name == tunName {
		return false
	}
	if attrs.Flags&net.FlagLoopback != 0 || attrs.Name == "lo" || u.Link.Type() == "tun" || u.Link.Type() == "tuntap" {
		return false
	}
	return true
}

func filterUnderlayRoutes(routes []netlink.Route, links map[int]netlink.Link, tunName string, vpnNets []netip.Prefix, wanTable int) ([]netlink.Route, []string) {
	var out []netlink.Route
	ifaceSet := make(map[string]struct{})

	for i := range routes {
		r := routes[i]
		if r.Table != 0 && r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		if r.Type != 0 && r.Type != unix.RTN_UNICAST {
			continue
		}
		if r.Scope != netlink.SCOPE_UNIVERSE && r.Scope != netlink.SCOPE_SITE && r.Scope != netlink.SCOPE_LINK {
			continue
		}
		if r.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
			continue
		}

		dstPfx, hasDst := ipNetToPrefix(r.Dst)
		if hasDst && dstPfx.Bits() > 0 && isPrefixWithinAny(dstPfx, vpnNets) {
			continue
		}
		if len(r.Src) > 0 && isIPWithinAny(r.Src, vpnNets) {
			continue
		}

		family := routeFamily(r)
		if family != netlink.FAMILY_V4 && family != netlink.FAMILY_V6 {
			continue
		}

		cloned := netlink.Route{
			Scope:    r.Scope,
			Priority: r.Priority,
			Family:   family,
			Table:    wanTable,
			Protocol: directFwdRouteProtocol,
			Type:     unix.RTN_UNICAST,
			Flags:    r.Flags & unix.RTNH_F_ONLINK,
			MTU:      r.MTU,
			MTULock:  r.MTULock,
			AdvMSS:   r.AdvMSS,
		}
		if r.Dst != nil {
			cloned.Dst = cloneIPNet(r.Dst)
		} else {
			cloned.Dst = defaultIPNetForFamily(family)
		}
		if len(r.Src) > 0 {
			cloned.Src = slices.Clone(r.Src)
		}
		if len(r.Gw) > 0 {
			cloned.Gw = slices.Clone(r.Gw)
		}

		if len(r.MultiPath) > 0 {
			var hops []*netlink.NexthopInfo
			for _, nh := range r.MultiPath {
				if nh == nil || nh.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
					continue
				}
				link, ok := links[nh.LinkIndex]
				if !ok || !isAllowedUnderlayLink(link, tunName) {
					continue
				}
				ifaceSet[link.Attrs().Name] = struct{}{}
				hops = append(hops, &netlink.NexthopInfo{
					LinkIndex: nh.LinkIndex,
					Hops:      nh.Hops,
					Gw:        slices.Clone(nh.Gw),
					Flags:     nh.Flags & unix.RTNH_F_ONLINK,
				})
			}
			if len(hops) == 0 {
				continue
			}
			cloned.MultiPath = hops
		} else {
			link, ok := links[r.LinkIndex]
			if !ok || !isAllowedUnderlayLink(link, tunName) {
				continue
			}
			ifaceSet[link.Attrs().Name] = struct{}{}
			cloned.LinkIndex = r.LinkIndex
		}

		out = append(out, cloned)
	}

	ifaces := make([]string, 0, len(ifaceSet))
	for name := range ifaceSet {
		ifaces = append(ifaces, name)
	}
	slices.Sort(ifaces)
	return out, ifaces
}

func isAllowedUnderlayLink(link netlink.Link, tunName string) bool {
	if link == nil {
		return false
	}
	attrs := link.Attrs()
	if attrs == nil || attrs.Name == "" {
		return false
	}
	if tunName != "" && attrs.Name == tunName {
		return false
	}
	if attrs.Flags&net.FlagLoopback != 0 || attrs.Name == "lo" {
		return false
	}
	if link.Type() == "tun" || link.Type() == "tuntap" {
		return false
	}
	if attrs.Flags&net.FlagUp == 0 {
		return false
	}
	return true
}

func ensureLooseRPFilter(procSysRoot, iface string) (bool, error) {
	if iface == "" || iface == "." || iface == ".." || strings.ContainsRune(iface, '/') {
		return false, fmt.Errorf("invalid interface name %q", iface)
	}
	allPath := filepath.Join(procSysRoot, "net", "ipv4", "conf", "all", "rp_filter")
	ifacePath := filepath.Join(procSysRoot, "net", "ipv4", "conf", iface, "rp_filter")

	allVal, err := readSysctlInt(allPath)
	if err != nil {
		return false, err
	}
	ifaceVal, err := readSysctlInt(ifacePath)
	if err != nil {
		return false, err
	}
	if ifaceVal == 1 || (allVal == 1 && ifaceVal != 2) {
		if err := os.WriteFile(ifacePath, []byte("2\n"), 0o644); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

func readSysctlInt(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	val, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, fmt.Errorf("parse sysctl %s: %w", path, err)
	}
	return val, nil
}

func normalizeVPNPrefixes(in []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() {
			out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
		}
	}
	return out
}

func ipNetToPrefix(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil || len(n.IP) == 0 {
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	ones, bits := n.Mask.Size()
	if bits == 0 || bits != addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones).Masked(), true
}

func isPrefixWithinAny(p netip.Prefix, vpnNets []netip.Prefix) bool {
	if !p.IsValid() || p.Bits() == 0 {
		return false
	}
	for _, vpn := range vpnNets {
		if !vpn.IsValid() || vpn.Bits() == 0 {
			continue
		}
		if vpn.Addr().Is4() != p.Addr().Is4() {
			continue
		}
		if vpn.Contains(p.Addr()) && p.Bits() >= vpn.Bits() {
			return true
		}
	}
	return false
}

func isIPWithinAny(ip net.IP, vpnNets []netip.Prefix) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, vpn := range vpnNets {
		if vpn.IsValid() && vpn.Bits() > 0 && vpn.Contains(addr) {
			return true
		}
	}
	return false
}

func routeFamily(r netlink.Route) int {
	if r.Family == netlink.FAMILY_V4 || r.Family == netlink.FAMILY_V6 {
		return r.Family
	}
	if r.Dst != nil && len(r.Dst.IP) > 0 {
		if r.Dst.IP.To4() != nil {
			return netlink.FAMILY_V4
		}
		return netlink.FAMILY_V6
	}
	if len(r.Gw) > 0 {
		if r.Gw.To4() != nil {
			return netlink.FAMILY_V4
		}
		return netlink.FAMILY_V6
	}
	if len(r.Src) > 0 {
		if r.Src.To4() != nil {
			return netlink.FAMILY_V4
		}
		return netlink.FAMILY_V6
	}
	return 0
}

func defaultIPNetForFamily(family int) *net.IPNet {
	if family == netlink.FAMILY_V6 {
		return &net.IPNet{IP: slices.Clone(net.IPv6zero), Mask: net.CIDRMask(0, 128)}
	}
	return &net.IPNet{IP: slices.Clone(net.IPv4zero), Mask: net.CIDRMask(0, 32)}
}

func cloneIPNet(n *net.IPNet) *net.IPNet {
	if n == nil {
		return nil
	}
	return &net.IPNet{
		IP:   slices.Clone(n.IP),
		Mask: slices.Clone(n.Mask),
	}
}

func containsEquivalentRoute(list []netlink.Route, target netlink.Route) bool {
	for i := range list {
		if routesEquivalent(list[i], target) {
			return true
		}
	}
	return false
}

func routesEquivalent(a, b netlink.Route) bool {
	if routeFamily(a) != routeFamily(b) ||
		a.Priority != b.Priority ||
		a.Scope != b.Scope ||
		a.LinkIndex != b.LinkIndex ||
		a.MTU != b.MTU ||
		a.MTULock != b.MTULock ||
		a.AdvMSS != b.AdvMSS ||
		(a.Flags&unix.RTNH_F_ONLINK) != (b.Flags&unix.RTNH_F_ONLINK) {
		return false
	}
	if !ipNetEqual(a.Dst, b.Dst, routeFamily(a)) || !a.Src.Equal(b.Src) || !a.Gw.Equal(b.Gw) {
		return false
	}
	if len(a.MultiPath) != len(b.MultiPath) {
		return false
	}
	for i := range a.MultiPath {
		ha, hb := a.MultiPath[i], b.MultiPath[i]
		if ha == nil || hb == nil {
			if ha != hb {
				return false
			}
			continue
		}
		if ha.LinkIndex != hb.LinkIndex ||
			ha.Hops != hb.Hops ||
			(ha.Flags&unix.RTNH_F_ONLINK) != (hb.Flags&unix.RTNH_F_ONLINK) ||
			!ha.Gw.Equal(hb.Gw) {
			return false
		}
	}
	return true
}

func ipNetEqual(a, b *net.IPNet, family int) bool {
	if a == nil {
		a = defaultIPNetForFamily(family)
	}
	if b == nil {
		b = defaultIPNetForFamily(family)
	}
	return a.IP.Equal(b.IP) && bytes.Equal(a.Mask, b.Mask)
}

func listLinksMap() (map[int]netlink.Link, error) {
	var links []netlink.Link
	var err error
	for range directFwdDumpRetries {
		links, err = netlink.LinkList()
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	m := make(map[int]netlink.Link, len(links))
	for _, link := range links {
		if link != nil && link.Attrs() != nil {
			m[link.Attrs().Index] = link
		}
	}
	return m, nil
}

func listMainRoutes() ([]netlink.Route, error) {
	var out []netlink.Route
	filter := &netlink.Route{Table: unix.RT_TABLE_MAIN}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := listRoutesWithRetry(fam, filter, netlink.RT_FILTER_TABLE)
		if err != nil {
			if fam == netlink.FAMILY_V6 && isIPv6UnsupportedErr(err) {
				continue
			}
			return nil, err
		}
		for i := range routes {
			if routes[i].Family == 0 {
				routes[i].Family = fam
			}
			out = append(out, routes[i])
		}
	}
	return out, nil
}

func listRoutesWithRetry(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	var routes []netlink.Route
	var err error
	for range directFwdDumpRetries {
		routes, err = netlink.RouteListFiltered(family, filter, mask)
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return routes, err
}

func listRulesWithRetry(family int, filter *netlink.Rule, mask uint64) ([]netlink.Rule, error) {
	var rules []netlink.Rule
	var err error
	for range directFwdDumpRetries {
		rules, err = netlink.RuleListFiltered(family, filter, mask)
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return rules, err
}

func isNetlinkPermissionErr(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, os.ErrPermission)
}

func isNotFoundErr(err error) bool {
	return errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist)
}

func isIPv6UnsupportedErr(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOPROTOOPT)
}
