//go:build windows

package nebula

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/slackhq/nebula/overlay"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	// winIPUnicastIf is Windows IP_UNICAST_IF (expects network byte order).
	winIPUnicastIf = 31
	// winIPv6UnicastIf is Windows IPV6_UNICAST_IF (expects host byte order).
	winIPv6UnicastIf = 31
)

type winUnderlayDialer struct {
	l          *slog.Logger
	wintunLUID winipcfg.LUID

	ifIndex4 atomic.Uint32
	ifIndex6 atomic.Uint32

	refreshMu sync.Mutex
	closed    atomic.Bool

	routeCB   *winipcfg.RouteChangeCallback
	closeOnce sync.Once
	closeErr  error
}

func newDirectUnderlayDialer(l *slog.Logger, dev overlay.Device, _ []netip.Prefix, _ directUnderlayConfig) (directUnderlayDialer, error) {
	var wintunLUID winipcfg.LUID
	if lp, ok := dev.(interface{ LUID() uint64 }); ok && lp != nil {
		wintunLUID = winipcfg.LUID(lp.LUID())
	}

	d := &winUnderlayDialer{
		l:          l,
		wintunLUID: wintunLUID,
	}
	d.refresh()

	cb, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, _ *winipcfg.MibIPforwardRow2) {
		d.refresh()
	})
	if err != nil {
		if l != nil {
			l.Warn("failed to register Windows route change callback; underlay updates will rely on rebind", "error", err)
		}
	} else {
		d.routeCB = cb
	}

	return d, nil
}

func (d *winUnderlayDialer) DialControl(network, address string, c syscall.RawConn) error {
	if d == nil || c == nil {
		return nil
	}

	family := detectUnderlayFamily(network, address)
	var idx uint32
	switch family {
	case windows.AF_INET:
		idx = d.ifIndex4.Load()
	case windows.AF_INET6:
		idx = d.ifIndex6.Load()
	default:
		return nil
	}
	if idx == 0 {
		return nil
	}

	var sockErr error
	if err := c.Control(func(fd uintptr) {
		switch family {
		case windows.AF_INET:
			beIdx := encodeWinIPv4UnicastIf(idx)
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, winIPUnicastIf, int(beIdx))
		case windows.AF_INET6:
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, winIPv6UnicastIf, int(idx))
		}
	}); err != nil {
		return err
	}
	return sockErr
}

func (d *winUnderlayDialer) NotifyRebind() {
	if d == nil {
		return
	}
	d.refresh()
}

func (d *winUnderlayDialer) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		if d.routeCB != nil {
			d.closeErr = d.routeCB.Unregister()
		}
	})
	return d.closeErr
}

func (d *winUnderlayDialer) refresh() {
	if d == nil || d.closed.Load() {
		return
	}

	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()

	if d.closed.Load() {
		return
	}

	ifs, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		if d.l != nil {
			d.l.Warn("failed to query Windows interface table for direct underlay dialer", "error", err)
		}
		return
	}

	if idx4, ok := discoverFamilyIfIndex(d.l, windows.AF_INET, ifs, d.wintunLUID); ok {
		prev := d.ifIndex4.Swap(idx4)
		if prev != idx4 && d.l != nil {
			d.l.Debug("updated Windows direct underlay interface", "family", "ipv4", "ifindex", idx4)
		}
	}

	if idx6, ok := discoverFamilyIfIndex(d.l, windows.AF_INET6, ifs, d.wintunLUID); ok {
		prev := d.ifIndex6.Swap(idx6)
		if prev != idx6 && d.l != nil {
			d.l.Debug("updated Windows direct underlay interface", "family", "ipv6", "ifindex", idx6)
		}
	}
}

func discoverFamilyIfIndex(l *slog.Logger, family winipcfg.AddressFamily, ifs []winipcfg.MibIfRow2, wintunLUID winipcfg.LUID) (uint32, bool) {
	routes, err := winipcfg.GetIPForwardTable2(family)
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		return 0, true
	}
	if err != nil {
		if l != nil {
			l.Warn("failed to query Windows route table for direct underlay dialer", "family", family, "error", err)
		}
		return 0, false
	}

	ipifs, err := winipcfg.GetIPInterfaceTable(family)
	if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		if l != nil {
			l.Warn("failed to query Windows IP interface table for direct underlay dialer", "family", family, "error", err)
		}
		return 0, false
	}

	return selectBestUnderlayIfIndex(routes, ipifs, ifs, wintunLUID), true
}

func selectBestUnderlayIfIndex(
	routes []winipcfg.MibIPforwardRow2,
	ipifs []winipcfg.MibIPInterfaceRow,
	ifs []winipcfg.MibIfRow2,
	wintunLUID winipcfg.LUID,
) uint32 {
	upLUIDs := make(map[winipcfg.LUID]uint32, len(ifs))
	for _, ifRow := range ifs {
		if ifRow.OperStatus == winipcfg.IfOperStatusUp {
			upLUIDs[ifRow.InterfaceLUID] = ifRow.InterfaceIndex
		}
	}

	ipifMetricByLUID := make(map[winipcfg.LUID]uint32, len(ipifs))
	for _, ipif := range ipifs {
		ipifMetricByLUID[ipif.InterfaceLUID] = ipif.Metric
	}

	var bestIfIndex uint32
	var bestMetric uint64
	found := false

	for _, row := range routes {
		if wintunLUID != 0 && row.InterfaceLUID == wintunLUID {
			continue
		}
		if row.DestinationPrefix.PrefixLength != 0 || row.Loopback {
			continue
		}
		ifIdxFromTable, isUp := upLUIDs[row.InterfaceLUID]
		if !isUp {
			continue
		}

		ifIndex := row.InterfaceIndex
		if ifIndex == 0 {
			ifIndex = ifIdxFromTable
		}
		if ifIndex == 0 {
			continue
		}

		combined := uint64(row.Metric) + uint64(ipifMetricByLUID[row.InterfaceLUID])
		if !found || combined < bestMetric {
			bestMetric = combined
			bestIfIndex = ifIndex
			found = true
		}
	}

	return bestIfIndex
}

// encodeWinIPv4UnicastIf converts a host-order interface index into the network
// byte order (htonl) uint32 expected by Windows IP_UNICAST_IF.
func encodeWinIPv4UnicastIf(ifIndex uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ifIndex)
	return binary.NativeEndian.Uint32(b[:])
}

func detectUnderlayFamily(network, address string) winipcfg.AddressFamily {
	switch {
	case network == "ip4" || strings.HasPrefix(network, "ip4:") || strings.HasSuffix(network, "4"):
		return windows.AF_INET
	case network == "ip6" || strings.HasPrefix(network, "ip6:") || strings.HasSuffix(network, "6"):
		return windows.AF_INET6
	}

	if ap, err := netip.ParseAddrPort(address); err == nil {
		addr := ap.Addr()
		if addr.Is4() {
			return windows.AF_INET
		}
		if addr.Is6() {
			return windows.AF_INET6
		}
	}

	if addr, err := netip.ParseAddr(address); err == nil {
		if addr.Is4() {
			return windows.AF_INET
		}
		if addr.Is6() {
			return windows.AF_INET6
		}
	}

	if host, _, err := net.SplitHostPort(address); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Is4() {
				return windows.AF_INET
			}
			if addr.Is6() {
				return windows.AF_INET6
			}
		}
	}

	return 0
}
