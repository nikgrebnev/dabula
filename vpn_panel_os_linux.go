//go:build linux && !android

package nebula

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var linuxStdBinDirs = []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"}

func newVpnOSDriver(l *slog.Logger, stateDir string) vpnOSDriver {
	return newLinuxVpnOSDriverWithBackend(l, stateDir, newRealLinuxOSBackend())
}

type realLinuxOSBackend struct {
	resolvConfPath string
}

func newRealLinuxOSBackend() *realLinuxOSBackend {
	return &realLinuxOSBackend{
		resolvConfPath: linuxVpnPanelResolvConfPath,
	}
}

func (b *realLinuxOSBackend) IsRoot() bool {
	return os.Geteuid() == 0
}

func (b *realLinuxOSBackend) HasNFT() bool {
	_, ok := linuxFindExecutable("nft", linuxStdBinDirs)
	return ok
}

func (b *realLinuxOSBackend) ApplyNFT(script string) error {
	nftPath, ok := linuxFindExecutable("nft", linuxStdBinDirs)
	if !ok {
		return errors.New("nft binary not found in PATH or standard sbin directories")
	}
	cmd := exec.Command(nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft -f -: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *realLinuxOSBackend) DeleteNFTTable(table string) error {
	if !isSafeInterfaceName(table) {
		return fmt.Errorf("invalid nftables table name %q", table)
	}
	nftPath, ok := linuxFindExecutable("nft", linuxStdBinDirs)
	if !ok {
		return nil
	}
	out, err := exec.Command(nftPath, "delete", "table", "inet", table).CombinedOutput()
	if err != nil && !isLinuxNFTNotFoundErr(string(out)) {
		return fmt.Errorf("nft delete table inet %s: %w (%s)", table, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *realLinuxOSBackend) FlushConntrack() error {
	ctPath, ok := linuxFindExecutable("conntrack", linuxStdBinDirs)
	if !ok {
		return nil
	}
	out, err := exec.Command(ctPath, "-F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("conntrack -F: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *realLinuxOSBackend) DeleteConntrackPrefix(p netip.Prefix) error {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return nil
	}
	ctPath, ok := linuxFindExecutable("conntrack", linuxStdBinDirs)
	if !ok {
		return nil
	}
	fam := "ipv4"
	if p.Addr().Is6() {
		fam = "ipv6"
	}
	out, err := exec.Command(ctPath, "-D", "-f", fam, "-d", p.Masked().String()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("conntrack -D -f %s -d %s: %w (%s)", fam, p.Masked(), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *realLinuxOSBackend) ProbePhysicalGateway(excludeTun string) (netip.Addr, string, error) {
	links, err := listLinksMap()
	if err != nil {
		return netip.Addr{}, "", fmt.Errorf("list links: %w", err)
	}
	routes, err := listRoutesWithRetry(
		netlink.FAMILY_V4,
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return netip.Addr{}, "", fmt.Errorf("list main IPv4 routes: %w", err)
	}
	return linuxSelectPhysicalGateway(routes, links, excludeTun)
}

func (b *realLinuxOSBackend) QueryRoutes(excludeTuns ...string) (linuxRouteSnapshot, error) {
	links, err := listLinksMap()
	if err != nil {
		return linuxRouteSnapshot{}, fmt.Errorf("list links: %w", err)
	}
	routes, err := listRoutesWithRetry(
		netlink.FAMILY_V4,
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return linuxRouteSnapshot{}, fmt.Errorf("list main IPv4 routes: %w", err)
	}
	return linuxBuildRouteSnapshot(routes, links, excludeTuns), nil
}

func (b *realLinuxOSBackend) CheckLinkUp(iface string) error {
	if !isSafeInterfaceName(iface) {
		return fmt.Errorf("invalid interface name %q", iface)
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return err
	}
	if link == nil || link.Attrs() == nil {
		return fmt.Errorf("interface %s has no attributes", iface)
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("interface %s is down", iface)
	}
	return nil
}

func (b *realLinuxOSBackend) ReplaceUnderlayRoute(dst netip.Prefix, gw netip.Addr, iface string) error {
	if !dst.IsValid() || !dst.Addr().Is4() {
		return fmt.Errorf("invalid IPv4 underlay prefix %q", dst)
	}
	if !gw.IsValid() || !gw.Is4() {
		return fmt.Errorf("invalid IPv4 underlay gateway %q", gw)
	}
	r := &netlink.Route{
		Dst:      linuxPrefixToIPNet(dst),
		Gw:       net.IP(gw.AsSlice()),
		Table:    unix.RT_TABLE_MAIN,
		Protocol: netlink.RouteProtocol(linuxVpnPanelRouteProto),
		Type:     unix.RTN_UNICAST,
		Scope:    netlink.SCOPE_UNIVERSE,
	}
	if iface != "" {
		link, err := netlink.LinkByName(iface)
		if err != nil {
			return fmt.Errorf("resolve physical interface %q: %w", iface, err)
		}
		if link == nil || link.Attrs() == nil {
			return fmt.Errorf("physical interface %q has no attributes", iface)
		}
		r.LinkIndex = link.Attrs().Index
	}
	err := netlink.RouteReplace(r)
	if errors.Is(err, unix.ENETUNREACH) && r.LinkIndex != 0 {
		// Handle /32 DHCP/cloud point-to-point gateways where GW lies outside interface subnet.
		r.Flags |= unix.RTNH_F_ONLINK
		err = netlink.RouteReplace(r)
	}
	return err
}

func (b *realLinuxOSBackend) DeleteUnderlayRoute(dst netip.Prefix, _ netip.Addr) error {
	if !dst.IsValid() || !dst.Addr().Is4() {
		return nil
	}
	norm := dst.Masked()
	routes, err := listRoutesWithRetry(
		netlink.FAMILY_V4,
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return err
	}
	var lastErr error
	for i := range routes {
		r := routes[i]
		if int(r.Protocol) != linuxVpnPanelRouteProto {
			continue
		}
		if r.Scope == netlink.SCOPE_LINK || len(r.Gw) == 0 {
			continue
		}
		pfx, ok := ipNetToPrefix(r.Dst)
		if !ok || pfx != norm {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !isNotFoundErr(err) {
			lastErr = err
		}
	}
	return lastErr
}

func (b *realLinuxOSBackend) ReplaceTunnelRoute(dst netip.Prefix, tunDev string) error {
	if !dst.IsValid() || !dst.Addr().Is4() {
		return fmt.Errorf("invalid IPv4 tunnel prefix %q", dst)
	}
	link, err := netlink.LinkByName(tunDev)
	if err != nil {
		return fmt.Errorf("resolve tunnel interface %q: %w", tunDev, err)
	}
	if link == nil || link.Attrs() == nil {
		return fmt.Errorf("tunnel interface %q has no attributes", tunDev)
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("tunnel interface %q is down", tunDev)
	}
	r := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       linuxPrefixToIPNet(dst),
		Scope:     netlink.SCOPE_LINK,
		Table:     unix.RT_TABLE_MAIN,
		Protocol:  netlink.RouteProtocol(linuxVpnPanelRouteProto),
		Type:      unix.RTN_UNICAST,
	}
	return netlink.RouteReplace(r)
}

func (b *realLinuxOSBackend) DeleteTunnelRoute(dst netip.Prefix) error {
	if !dst.IsValid() || !dst.Addr().Is4() {
		return nil
	}
	norm := dst.Masked()
	routes, err := listRoutesWithRetry(
		netlink.FAMILY_V4,
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return err
	}
	var lastErr error
	for i := range routes {
		r := routes[i]
		if int(r.Protocol) != linuxVpnPanelRouteProto || len(r.Gw) > 0 {
			continue
		}
		pfx, ok := ipNetToPrefix(r.Dst)
		if !ok || pfx != norm {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !isNotFoundErr(err) {
			lastErr = err
		}
	}
	return lastErr
}

func (b *realLinuxOSBackend) HasSystemdResolved() bool {
	rcPath, ok := linuxFindExecutable("resolvectl", linuxStdBinDirs)
	if !ok {
		return false
	}
	if _, err := exec.Command(rcPath, "status").CombinedOutput(); err != nil {
		return false
	}
	raw, symlinkTarget, _ := b.ReadResolvConf()
	return linuxResolvConfUsesResolved(symlinkTarget, string(raw))
}

func (b *realLinuxOSBackend) ResolvedSetDNS(iface string, servers []netip.Addr, defaultRoute bool) error {
	if !isSafeInterfaceName(iface) {
		return fmt.Errorf("invalid interface name %q", iface)
	}
	if len(servers) == 0 {
		return errors.New("no DNS servers provided")
	}
	rcPath, ok := linuxFindExecutable("resolvectl", linuxStdBinDirs)
	if !ok {
		return errors.New("resolvectl binary not found")
	}
	args := make([]string, 0, 2+len(servers))
	args = append(args, "dns", iface)
	for _, ip := range servers {
		args = append(args, ip.Unmap().String())
	}
	if out, err := exec.Command(rcPath, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("resolvectl dns %s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
	}
	if defaultRoute {
		if out, err := exec.Command(rcPath, "domain", iface, "~.").CombinedOutput(); err != nil {
			return fmt.Errorf("resolvectl domain %s ~.: %w (%s)", iface, err, strings.TrimSpace(string(out)))
		}
	}
	_, _ = exec.Command(rcPath, "flush-caches").CombinedOutput()
	return nil
}

func (b *realLinuxOSBackend) ResolvedRevert(iface string) error {
	if !isSafeInterfaceName(iface) {
		return fmt.Errorf("invalid interface name %q", iface)
	}
	rcPath, ok := linuxFindExecutable("resolvectl", linuxStdBinDirs)
	if !ok {
		return nil
	}
	out, err := exec.Command(rcPath, "revert", iface).CombinedOutput()
	_, _ = exec.Command(rcPath, "flush-caches").CombinedOutput()
	if err != nil {
		return fmt.Errorf("resolvectl revert %s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *realLinuxOSBackend) ReadResolvConf() (raw []byte, symlinkTarget string, err error) {
	path := b.resolvConfPath
	fi, lstatErr := os.Lstat(path)
	if lstatErr != nil {
		return nil, "", lstatErr
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		target, linkErr := os.Readlink(path)
		if linkErr != nil {
			return nil, "", linkErr
		}
		// Best-effort read through symlink to record SavedDNS for observability.
		data, _ := os.ReadFile(path)
		return data, target, nil
	}
	data, readErr := os.ReadFile(path)
	return data, "", readErr
}

func (b *realLinuxOSBackend) WriteResolvConf(content []byte) error {
	path := b.resolvConfPath
	dir := filepath.Dir(path)
	tmp := filepath.Join(dir, ".nebula-resolv.conf.tmp")
	if err := os.WriteFile(tmp, content, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		// Fallback for bind-mounted /etc/resolv.conf (e.g. inside containers).
		if errors.Is(err, unix.EBUSY) || errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EPERM) {
			if writeErr := os.WriteFile(path, content, 0o644); writeErr == nil {
				_ = os.Chmod(path, 0o644)
				return nil
			}
		}
		return err
	}
	return nil
}

func (b *realLinuxOSBackend) RestoreResolvConfSymlink(target string) error {
	path := b.resolvConfPath
	dir := filepath.Dir(path)
	tmp := filepath.Join(dir, ".nebula-resolv.conf.symlink.tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func linuxFindExecutable(name string, extraDirs []string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p, true
	}
	for _, dir := range extraDirs {
		cand := filepath.Join(dir, name)
		fi, err := os.Stat(cand)
		if err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return cand, true
		}
	}
	return "", false
}

func linuxPrefixToIPNet(p netip.Prefix) *net.IPNet {
	norm := p.Masked()
	return &net.IPNet{
		IP:   net.IP(norm.Addr().AsSlice()),
		Mask: net.CIDRMask(norm.Bits(), norm.Addr().BitLen()),
	}
}

func linuxSelectPhysicalGateway(routes []netlink.Route, links map[int]netlink.Link, excludeTun string) (netip.Addr, string, error) {
	type gwCandidate struct {
		gw       netip.Addr
		iface    string
		linkIdx  int
		priority int
	}
	var best *gwCandidate

	consider := func(linkIdx int, rawGW net.IP, priority int) {
		v4 := rawGW.To4()
		if v4 == nil {
			return
		}
		gw, ok := netip.AddrFromSlice(v4)
		if !ok || !gw.IsValid() || !gw.Is4() || gw.IsUnspecified() || gw.IsLoopback() {
			return
		}
		link, exists := links[linkIdx]
		if !exists || link == nil || link.Attrs() == nil {
			return
		}
		attrs := link.Attrs()
		if attrs.Name == "" || attrs.Name == "lo" || attrs.Flags&net.FlagLoopback != 0 {
			return
		}
		if attrs.Flags&net.FlagUp == 0 {
			return
		}
		if excludeTun != "" && attrs.Name == excludeTun {
			return
		}
		cand := gwCandidate{
			gw:       gw,
			iface:    attrs.Name,
			linkIdx:  linkIdx,
			priority: priority,
		}
		if best == nil ||
			cand.priority < best.priority ||
			(cand.priority == best.priority && cand.linkIdx < best.linkIdx) ||
			(cand.priority == best.priority && cand.linkIdx == best.linkIdx && cand.iface < best.iface) ||
			(cand.priority == best.priority && cand.linkIdx == best.linkIdx && cand.iface == best.iface && cand.gw.Compare(best.gw) < 0) {
			c := cand
			best = &c
		}
	}

	for i := range routes {
		r := routes[i]
		if r.Table != 0 && r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		if r.Type != 0 && r.Type != unix.RTN_UNICAST {
			continue
		}
		if int(r.Protocol) == linuxVpnPanelRouteProto {
			continue
		}
		if r.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
			continue
		}
		if r.Dst != nil {
			pfx, ok := ipNetToPrefix(r.Dst)
			if !ok || !pfx.Addr().Is4() || pfx.Bits() != 0 {
				continue
			}
		}
		if len(r.MultiPath) > 0 {
			for _, nh := range r.MultiPath {
				if nh == nil || nh.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
					continue
				}
				consider(nh.LinkIndex, nh.Gw, r.Priority)
			}
		} else {
			consider(r.LinkIndex, r.Gw, r.Priority)
		}
	}

	if best == nil {
		return netip.Addr{}, "", errNoPhysicalGateway
	}
	return best.gw, best.iface, nil
}

func linuxBuildRouteSnapshot(routes []netlink.Route, links map[int]netlink.Link, excludeTuns []string) linuxRouteSnapshot {
	excludeSet := make(map[string]struct{}, len(excludeTuns))
	for _, t := range excludeTuns {
		if t != "" {
			excludeSet[t] = struct{}{}
		}
	}

	var snap linuxRouteSnapshot
	seenLinks := make(map[netip.Prefix]struct{})
	for i := range routes {
		r := routes[i]
		if r.Table != 0 && r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		if r.Type != 0 && r.Type != unix.RTN_UNICAST {
			continue
		}
		if r.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
			continue
		}
		pfx, ok := ipNetToPrefix(r.Dst)
		if !ok || !pfx.Addr().Is4() || pfx.Bits() == 0 {
			continue
		}

		var iface string
		var isLoopback bool
		if link, exists := links[r.LinkIndex]; exists && link != nil && link.Attrs() != nil {
			iface = link.Attrs().Name
			isLoopback = iface == "lo" || link.Attrs().Flags&net.FlagLoopback != 0
		}
		_, isExcludedTun := excludeSet[iface]

		var gw netip.Addr
		if v4 := r.Gw.To4(); v4 != nil {
			if addr, addrOK := netip.AddrFromSlice(v4); addrOK && addr.IsValid() && addr.Is4() {
				gw = addr
			}
		}

		isDirect := r.Scope == netlink.SCOPE_LINK &&
			!gw.IsValid() &&
			int(r.Protocol) != linuxVpnPanelRouteProto &&
			!isExcludedTun &&
			!isLoopback

		snap.Routes = append(snap.Routes, linuxRouteInfo{
			Dst:      pfx,
			GW:       gw,
			Iface:    iface,
			IsDirect: isDirect,
			Protocol: int(r.Protocol),
			Priority: r.Priority,
		})
		if isDirect {
			if _, dup := seenLinks[pfx]; !dup {
				seenLinks[pfx] = struct{}{}
				snap.DirectLinks = append(snap.DirectLinks, pfx)
			}
		}
	}
	slices.SortFunc(snap.DirectLinks, comparePrefixes)
	return snap
}
