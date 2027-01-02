package nebula

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/gaissmai/bart"
)

const (
	linuxVpnPanelStateName        = "os_state.json"
	linuxVpnPanelPFTokenName      = "pf.token"
	linuxVpnPanelPFTokenContent   = "nft:nebula_vpn_panel\n"
	linuxVpnPanelNFTTable         = "nebula_vpn_panel"
	linuxVpnPanelResolvBackupName = "resolv.conf.bak"
	linuxVpnPanelResolvConfPath   = "/etc/resolv.conf"

	// linuxVpnPanelRouteProto tags all host routes owned by vpn_panel on Linux
	// so Restore/Recover cleanly removes only our own routes and never touches
	// kernel/DHCP routes or direct_fwd's policy table (proto 197, table 5182).
	linuxVpnPanelRouteProto = 198

	linuxDNSModeResolved   = "resolved"
	linuxDNSModeResolvConf = "resolvconf"

	linuxVpnPanelMaxTargetedConntrackKills = 128
)

var (
	linuxSplitDefaultLow  = netip.MustParsePrefix("0.0.0.0/1")
	linuxSplitDefaultHigh = netip.MustParsePrefix("128.0.0.0/1")
)

// linuxRouteInfo describes an IPv4 unicast route in RT_TABLE_MAIN.
type linuxRouteInfo struct {
	Dst      netip.Prefix
	GW       netip.Addr
	Iface    string
	IsDirect bool // connected SCOPE_LINK subnet (non-proto-198, non-tun, non-lo)
	Protocol int
	Priority int
}

// linuxRouteSnapshot captures the live IPv4 RT_TABLE_MAIN routing table view
// needed for safe underlay route reconciliation and cleanup.
type linuxRouteSnapshot struct {
	DirectLinks []netip.Prefix
	Routes      []linuxRouteInfo
}

// linuxOSBackend abstracts Linux netlink, nftables, conntrack, and DNS operations
// so all state-machine, fail-closed, and ruleset logic is testable cross-platform.
type linuxOSBackend interface {
	IsRoot() bool
	HasNFT() bool
	ApplyNFT(script string) error
	DeleteNFTTable(table string) error

	FlushConntrack() error
	DeleteConntrackPrefix(p netip.Prefix) error

	ProbePhysicalGateway(excludeTun string) (gw netip.Addr, iface string, err error)
	QueryRoutes(excludeTuns ...string) (linuxRouteSnapshot, error)
	CheckLinkUp(iface string) error
	ReplaceUnderlayRoute(dst netip.Prefix, gw netip.Addr, iface string) error
	DeleteUnderlayRoute(dst netip.Prefix, gw netip.Addr) error
	ReplaceTunnelRoute(dst netip.Prefix, tunDev string) error
	DeleteTunnelRoute(dst netip.Prefix) error

	HasSystemdResolved() bool
	ResolvedSetDNS(iface string, servers []netip.Addr, defaultRoute bool) error
	ResolvedRevert(iface string) error

	ReadResolvConf() (raw []byte, symlinkTarget string, err error)
	WriteResolvConf(content []byte) error
	RestoreResolvConfSymlink(target string) error
}

// linuxNFTConfig carries the pure inputs needed to render an atomic nftables
// ruleset for table inet nebula_vpn_panel.
type linuxNFTConfig struct {
	TunDev             string
	Killswitch         bool
	BlockIPv6          bool
	DefaultAction      string
	PendingSync        bool
	UnderlayGW         netip.Addr
	BypassCIDRs        []netip.Prefix
	PeerCIDRs          []netip.Prefix
	DirectNets         []netip.Prefix
	ViaStaticNets      []netip.Prefix
	ViaNets            []netip.Prefix
	DirectDynamicNets  []netip.Prefix
	DirectDNSUpstreams []netip.Addr
}

type linuxPersistedState struct {
	OrigGW             string            `json:"origGW,omitempty"`
	OrigIface          string            `json:"origIface,omitempty"`
	DNSMode            string            `json:"dnsMode,omitempty"`
	DNSIface           string            `json:"dnsIface,omitempty"`
	DNSDomainRouting   bool              `json:"dnsDomainRouting,omitempty"`
	SavedDNS           []string          `json:"savedDNS,omitempty"`
	SavedResolvSymlink string            `json:"savedResolvSymlink,omitempty"`
	SavedResolvBackup  bool              `json:"savedResolvBackup,omitempty"`
	DNSModified        bool              `json:"dnsModified,omitempty"`
	AppliedDNS         []string          `json:"appliedDNS,omitempty"`
	UnderlayRoutes     []string          `json:"underlayRoutes,omitempty"`
	UnderlayRouteGWs   map[string]string `json:"underlayRouteGWs,omitempty"`
	TunnelRoutes       []string          `json:"tunnelRoutes,omitempty"`
	DefaultRoutes      bool              `json:"defaultRoutes,omitempty"`
	TunDev             string            `json:"tunDev,omitempty"`
	NFTActive          bool              `json:"nftActive,omitempty"`
	KillswitchOn       bool              `json:"killswitchOn,omitempty"`
	IPv6Blocked        bool              `json:"ipv6Blocked,omitempty"`
}

func (s linuxPersistedState) clone() linuxPersistedState {
	s.SavedDNS = slices.Clone(s.SavedDNS)
	s.AppliedDNS = slices.Clone(s.AppliedDNS)
	s.UnderlayRoutes = slices.Clone(s.UnderlayRoutes)
	s.UnderlayRouteGWs = maps.Clone(s.UnderlayRouteGWs)
	s.TunnelRoutes = slices.Clone(s.TunnelRoutes)
	return s
}

func backfillLinuxUnderlayRouteGWs(s *linuxPersistedState) {
	if len(s.UnderlayRoutes) == 0 || len(s.UnderlayRouteGWs) > 0 || s.OrigGW == "" {
		return
	}
	gw, err := netip.ParseAddr(s.OrigGW)
	if err != nil || !gw.Is4() {
		return
	}
	s.UnderlayRouteGWs = make(map[string]string, len(s.UnderlayRoutes))
	gwStr := gw.String()
	for _, cidr := range s.UnderlayRoutes {
		s.UnderlayRouteGWs[cidr] = gwStr
	}
}

type linuxVpnOSDriver struct {
	l        *slog.Logger
	stateDir string
	backend  linuxOSBackend

	mu                sync.Mutex
	active            bool
	hasLastApplied    bool
	lastAppliedReq    vpnOSApplyRequest
	lastAppliedPolicy vpnOSRoutePolicy
	state             linuxPersistedState
	lastError         string

	hasLastNFTPolicy     bool
	hasLastDirectDynamic bool
	lastDirectDynamic    []netip.Prefix
	lastDefaultAction    string
	lastPendingSync      bool
	lastDirectAllowed    *bart.Lite
	lastViaBlocked       *bart.Lite
}

func newLinuxVpnOSDriverWithBackend(l *slog.Logger, stateDir string, backend linuxOSBackend) *linuxVpnOSDriver {
	if l == nil {
		l = slog.Default()
	}
	if stateDir == "" {
		stateDir = defaultVpnPanelStateDir()
	}
	return &linuxVpnOSDriver{
		l:        l,
		stateDir: stateDir,
		backend:  backend,
	}
}

var (
	_ vpnOSDriver              = (*linuxVpnOSDriver)(nil)
	_ vpnOSRoutePolicyDriver   = (*linuxVpnOSDriver)(nil)
	_ vpnOSDirectDynamicSyncer = (*linuxVpnOSDriver)(nil)
)

func (d *linuxVpnOSDriver) Capabilities() vpnOSCapabilities {
	return vpnOSCapabilities{
		Supported:           true,
		KillswitchSupported: d.backend.HasNFT(),
		DNSSupported:        true,
		RouteSupported:      true,
	}
}

func (d *linuxVpnOSDriver) statePath() string {
	return filepath.Join(d.stateDir, linuxVpnPanelStateName)
}
func (d *linuxVpnOSDriver) pfTokenPath() string {
	return filepath.Join(d.stateDir, linuxVpnPanelPFTokenName)
}
func (d *linuxVpnOSDriver) resolvBackupPath() string {
	return filepath.Join(d.stateDir, linuxVpnPanelResolvBackupName)
}

// Recover inspects stateDir for leftover artifacts from an unclean shutdown and
// cleanly removes any saved nftables table, managed routes, and DNS changes.
func (d *linuxVpnOSDriver) Recover() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	hasState := linuxFileExists(d.statePath())
	hasToken := linuxFileExists(d.pfTokenPath())
	hasResolvBak := linuxFileExists(d.resolvBackupPath())
	if !hasState && !hasToken && !hasResolvBak {
		return nil
	}
	if !d.backend.IsRoot() {
		return errors.New("Linux vpn_panel recovery requires root privileges (run via sudo)")
	}
	d.l.Warn("Recovering leftover Linux vpn_panel OS state from previous run", "stateDir", d.stateDir)

	var saved linuxPersistedState
	if hasState {
		if raw, err := os.ReadFile(d.statePath()); err == nil {
			_ = json.Unmarshal(raw, &saved)
			backfillLinuxUnderlayRouteGWs(&saved)
		}
	}
	if hasResolvBak && !saved.DNSModified {
		saved.DNSModified = true
		saved.DNSMode = linuxDNSModeResolvConf
		saved.SavedResolvBackup = true
	}
	d.state = saved
	d.active = true
	return d.restoreLocked()
}

func (d *linuxVpnOSDriver) Apply(req vpnOSApplyRequest) error {
	return d.ApplyWithPolicy(req, vpnOSRoutePolicy{})
}

func (d *linuxVpnOSDriver) ApplyWithPolicy(req vpnOSApplyRequest, policy vpnOSRoutePolicy) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	// Under default_action: direct, host routes are IPv4-only, so always enforce
	// IPv6 blocking via nftables to prevent physical IPv6 bypass.
	if policy.DefaultAction == "direct" {
		req.BlockIPv6 = true
	}

	if req.isEmpty() {
		return d.restoreLocked()
	}
	if !d.backend.IsRoot() {
		err := errors.New("Linux routing, nftables killswitch, and DNS changes require root privileges (run Nebula as root or systemd service)")
		d.lastError = err.Error()
		return err
	}
	if err := linuxValidateApplyTunDev(req); err != nil {
		d.lastError = err.Error()
		return err
	}

	wasActive := d.active
	hadToken := linuxReadPFToken(d.pfTokenPath()) != ""
	if !d.active {
		d.adoptPersistedStateLocked()
	}
	prevState := d.state.clone()
	if err := d.refreshUnderlayLocked(req.TunDev); err != nil {
		d.lastError = err.Error()
		return err
	}
	if err := d.ensureStateDir(); err != nil {
		d.lastError = err.Error()
		return err
	}

	if err := d.applySequenceLocked(req, policy, hadToken); err != nil {
		d.lastError = err.Error()
		keepFailClosed := hadToken || d.state.KillswitchOn || req.Killswitch
		if wasActive {
			d.rollbackToLastAppliedLocked(prevState, keepFailClosed)
		} else if keepFailClosed {
			d.restoreFailClosedStateLocked(prevState)
		} else {
			_ = d.restoreLocked()
		}
		return err
	}

	d.active = true
	d.hasLastApplied = true
	d.lastAppliedReq = req.clone()
	d.lastAppliedPolicy = policy.clone()
	d.lastError = ""
	return d.persistStateLocked()
}

// adoptPersistedStateLocked loads os_state.json left by a prior Always-On run so
// saved DNS configuration, owned routes, and nftables killswitch state are preserved.
func (d *linuxVpnOSDriver) adoptPersistedStateLocked() {
	raw, err := os.ReadFile(d.statePath())
	if err != nil {
		return
	}
	var saved linuxPersistedState
	if err := json.Unmarshal(raw, &saved); err == nil {
		backfillLinuxUnderlayRouteGWs(&saved)
		d.state = saved
	}
}

func linuxValidateApplyTunDev(req vpnOSApplyRequest) error {
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0 || req.Killswitch || req.BlockIPv6
	if needTun && !isSafeInterfaceName(req.TunDev) {
		return fmt.Errorf("invalid tunnel device name %q", req.TunDev)
	}
	return nil
}

// rollbackToLastAppliedLocked restores the last known-good request after a
// mid-sequence failure while active, preventing host kernel and UI split-brain.
// When keepFailClosed is true it never tears down nftables or tunnel default routes.
func (d *linuxVpnOSDriver) rollbackToLastAppliedLocked(prevState linuxPersistedState, keepFailClosed bool) {
	if d.hasLastApplied && !d.lastAppliedReq.isEmpty() {
		hadToken := linuxReadPFToken(d.pfTokenPath()) != ""
		if err := d.applySequenceLocked(d.lastAppliedReq, d.lastAppliedPolicy, hadToken); err == nil {
			_ = d.persistStateLocked()
			return
		} else if keepFailClosed {
			d.l.Warn("Failed to re-apply previous Linux vpn_panel state; staying fail-closed", "error", err)
		} else {
			d.l.Warn("Failed to re-apply previous Linux vpn_panel state; restoring host defaults", "error", err)
		}
	}
	if keepFailClosed {
		d.restoreFailClosedStateLocked(prevState)
		return
	}
	_ = d.restoreLocked()
}

// restoreFailClosedStateLocked rolls back in-memory underlay metadata to prevState
// while preserving live kernel route, nftables, and DNS tracking so fail-closed state
// stays intact and accurately reflected in os_state.json.
func (d *linuxVpnOSDriver) restoreFailClosedStateLocked(prevState linuxPersistedState) {
	cur := d.state
	d.state = prevState
	d.state.UnderlayRoutes = cur.UnderlayRoutes
	d.state.UnderlayRouteGWs = cur.UnderlayRouteGWs
	d.state.TunnelRoutes = cur.TunnelRoutes
	d.state.DefaultRoutes = cur.DefaultRoutes
	d.state.TunDev = cur.TunDev
	d.state.NFTActive = cur.NFTActive
	d.state.KillswitchOn = cur.KillswitchOn
	d.state.IPv6Blocked = cur.IPv6Blocked
	d.state.DNSMode = cur.DNSMode
	d.state.DNSIface = cur.DNSIface
	d.state.DNSDomainRouting = cur.DNSDomainRouting
	d.state.DNSModified = cur.DNSModified
	d.state.SavedDNS = cur.SavedDNS
	d.state.SavedResolvSymlink = cur.SavedResolvSymlink
	d.state.SavedResolvBackup = cur.SavedResolvBackup
	d.state.AppliedDNS = cur.AppliedDNS
	if d.state.NFTActive || len(d.state.UnderlayRoutes) > 0 || len(d.state.TunnelRoutes) > 0 || d.state.DefaultRoutes || d.state.DNSModified {
		_ = d.persistStateLocked()
	}
}

func (d *linuxVpnOSDriver) refreshUnderlayLocked(tunDev string) error {
	gw, iface, err := d.backend.ProbePhysicalGateway(tunDev)
	if err != nil {
		if errors.Is(err, errNoPhysicalGateway) {
			return err
		}
		return fmt.Errorf("%w: %v", errNoPhysicalGateway, err)
	}
	if !gw.IsValid() || !gw.Is4() || iface == "" || iface == "lo" || (tunDev != "" && iface == tunDev) {
		return fmt.Errorf("%w (got gw=%q iface=%q)", errNoPhysicalGateway, gw, iface)
	}
	if d.state.OrigIface != "" && iface != d.state.OrigIface {
		if d.state.DNSModified && d.state.DNSMode == linuxDNSModeResolved && d.state.DNSIface == d.state.OrigIface {
			// Restore DNS on the previous physical interface before switching interfaces
			// so a subsequent failure never orphans stale per-interface resolved settings.
			d.restoreDNSLocked()
		} else if !d.state.DNSModified {
			d.state.SavedDNS = nil
			d.state.SavedResolvSymlink = ""
			d.state.SavedResolvBackup = false
		}
	}
	d.state.OrigGW = gw.String()
	d.state.OrigIface = iface
	return nil
}

func (d *linuxVpnOSDriver) applySequenceLocked(req vpnOSApplyRequest, policy vpnOSRoutePolicy, hadToken bool) error {
	if err := linuxValidateApplyTunDev(req); err != nil {
		return err
	}
	origGW, err := netip.ParseAddr(d.state.OrigGW)
	if err != nil || !origGW.Is4() {
		return fmt.Errorf("invalid saved physical gateway %q", d.state.OrigGW)
	}

	// Step 1: Activate or atomically update nftables killswitch FIRST (fail-closed zero-leak order).
	if err := d.applyFirewallLocked(req, policy, origGW, hadToken); err != nil {
		return err
	}

	// Step 2: Reconcile underlay host routes in RT_TABLE_MAIN (bypass + Nebula peers;
	// split-direct only when direct_mode != "userspace"). Physical 0.0.0.0/0 is never
	// modified so direct_fwd's wan_table 5182 stays in sync automatically.
	var underlayDirect []netip.Prefix
	if policy.DirectMode != "userspace" {
		underlayDirect = req.SplitDirectCIDRs
	}
	underlayTargets := mergePrefixes(req.BypassCIDRs, req.UnderlayPeers, underlayDirect, false)
	if err := d.reconcileUnderlayRoutesLocked(underlayTargets, origGW, d.state.OrigIface, req.TunDev); err != nil {
		return err
	}

	// Step 3: Persist os_state.json atomically before mutating tunnel routes or DNS.
	if err := d.persistStateLocked(); err != nil {
		return err
	}

	// Step 4: Reconcile split-default (0.0.0.0/1, 128.0.0.0/1) and split-tunnel routes via TUN.
	if err := d.reconcileTunnelRoutesLocked(req); err != nil {
		return err
	}

	// Step 5: Reconcile DNS (systemd-resolved via resolvectl, or /etc/resolv.conf fallback).
	if err := d.reconcileDNSLocked(req); err != nil {
		return err
	}
	return nil
}

func (d *linuxVpnOSDriver) applyFirewallLocked(req vpnOSApplyRequest, policy vpnOSRoutePolicy, origGW netip.Addr, hadToken bool) error {
	if policy.DefaultAction == "direct" {
		req.BlockIPv6 = true
	}
	if !req.Killswitch && !req.BlockIPv6 {
		if d.state.NFTActive || linuxFileExists(d.pfTokenPath()) {
			return d.disableFirewallLocked()
		}
		return nil
	}
	if !d.backend.HasNFT() {
		return errors.New("nftables (nft) is unavailable; Linux killswitch and IPv6 blocking require nft")
	}

	includeV6 := !req.BlockIPv6
	var bypassAll []netip.Prefix
	if policy.DirectMode == "userspace" {
		bypassAll = normalizePrefixes(req.BypassCIDRs, netip.Addr{}, includeV6)
	} else {
		bypassAll = mergePrefixes(req.BypassCIDRs, req.SplitDirectCIDRs, nil, includeV6)
	}
	directNets := normalizePrefixes(policy.DirectNets, netip.Addr{}, includeV6)
	viaStaticNets := normalizePrefixes(policy.ViaStaticNets, netip.Addr{}, includeV6)
	viaNets := normalizePrefixes(policy.ViaNets, netip.Addr{}, includeV6)
	directDynamic := normalizePrefixes(policy.DirectDynamicNets, netip.Addr{}, includeV6)
	pendingSync := policy.PendingSync || policy.DirectSuppressed

	nftCfg := linuxNFTConfig{
		TunDev:             req.TunDev,
		Killswitch:         req.Killswitch,
		BlockIPv6:          req.BlockIPv6,
		DefaultAction:      policy.DefaultAction,
		PendingSync:        pendingSync,
		UnderlayGW:         origGW,
		BypassCIDRs:        bypassAll,
		PeerCIDRs:          req.UnderlayPeers,
		DirectNets:         directNets,
		ViaStaticNets:      viaStaticNets,
		ViaNets:            viaNets,
		DirectDynamicNets:  directDynamic,
		DirectDNSUpstreams: slices.Clone(req.DirectDNSUpstreams),
	}

	script, err := generateLinuxNFTRuleset(nftCfg)
	if err != nil {
		return fmt.Errorf("generate nftables rules: %w", err)
	}
	wasNFTActive := d.state.NFTActive || hadToken
	wasKillswitchActive := d.state.KillswitchOn || (!d.active && hadToken)

	if err := d.backend.ApplyNFT(script); err != nil {
		return fmt.Errorf("apply nftables rules: %w", err)
	}
	if err := linuxWriteFileAtomic(d.pfTokenPath(), []byte(linuxVpnPanelPFTokenContent), 0o600); err != nil {
		if !wasNFTActive {
			_ = d.backend.DeleteNFTTable(linuxVpnPanelNFTTable)
		}
		return fmt.Errorf("write pf.token sentinel: %w", err)
	}

	newDirectAllowed := prefixesToBartLite(directNets, directDynamic)
	newViaBlocked := prefixesToBartLite(viaStaticNets, viaNets)

	// Best-effort conntrack cleanup when activating killswitch or moving prefixes
	// from direct -> via. Never fatal if conntrack is absent because stateless
	// output hook rules already drop disallowed outbound packets immediately.
	if req.Killswitch && !wasKillswitchActive {
		_ = d.backend.FlushConntrack()
	} else if req.Killswitch && wasKillswitchActive && d.hasLastNFTPolicy {
		if d.lastDefaultAction == "direct" && !d.lastPendingSync && (policy.DefaultAction != "direct" || pendingSync) {
			_ = d.backend.FlushConntrack()
		} else {
			moved := new(bart.Lite)
			if newViaBlocked.Size() > 0 {
				if d.lastViaBlocked != nil && d.lastViaBlocked.Size() > 0 {
					moved = moved.UnionPersist(newViaBlocked.DifferencePersist(d.lastViaBlocked))
				} else {
					moved = moved.UnionPersist(newViaBlocked)
				}
			}
			if d.lastDirectAllowed != nil && d.lastDirectAllowed.Size() > 0 {
				if newDirectAllowed.Size() > 0 {
					moved = moved.UnionPersist(d.lastDirectAllowed.DifferencePersist(newDirectAllowed))
				} else {
					moved = moved.UnionPersist(d.lastDirectAllowed)
				}
			}
			if moved.Size() > 0 {
				d.cleanupConntrackForMovedLocked(moved.AggregatePersist())
			}
		}
	}

	d.hasLastNFTPolicy = req.Killswitch
	if req.Killswitch {
		d.hasLastDirectDynamic = len(directDynamic) > 0
		d.lastDirectDynamic = slices.Clone(directDynamic)
	} else {
		d.hasLastDirectDynamic = false
		d.lastDirectDynamic = nil
	}
	d.lastDefaultAction = policy.DefaultAction
	d.lastPendingSync = pendingSync
	d.lastDirectAllowed = newDirectAllowed
	d.lastViaBlocked = newViaBlocked

	d.state.NFTActive = true
	d.state.KillswitchOn = req.Killswitch
	d.state.IPv6Blocked = req.BlockIPv6
	return nil
}

// SyncDirectDynamic synchronously reconciles the dynamic direct nftables set
// using the cached applied request and policy without touching routes or DNS.
func (d *linuxVpnOSDriver) SyncDirectDynamic(prefixes []netip.Prefix) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.active || !d.state.KillswitchOn || !d.hasLastApplied {
		return nil
	}
	includeV6 := !d.state.IPv6Blocked
	norm := normalizePrefixes(prefixes, netip.Addr{}, includeV6)
	if err := rejectZeroPrefixes("direct_dynamic", norm); err != nil {
		return err
	}
	if slices.Equal(d.lastDirectDynamic, norm) && (len(norm) > 0 || !d.hasLastDirectDynamic) {
		return nil
	}

	origGW, err := netip.ParseAddr(d.state.OrigGW)
	if err != nil || !origGW.Is4() {
		return fmt.Errorf("invalid saved physical gateway %q", d.state.OrigGW)
	}

	updatedPolicy := d.lastAppliedPolicy.clone()
	updatedPolicy.DirectDynamicNets = slices.Clone(norm)
	hadToken := linuxReadPFToken(d.pfTokenPath()) != ""

	if err := d.applyFirewallLocked(d.lastAppliedReq, updatedPolicy, origGW, hadToken); err != nil {
		d.lastError = err.Error()
		return err
	}

	d.lastAppliedPolicy = updatedPolicy
	d.lastError = ""
	return nil
}

func (d *linuxVpnOSDriver) cleanupConntrackForMovedLocked(moved *bart.Lite) {
	if moved == nil || moved.Size() == 0 {
		return
	}
	var pfxs []netip.Prefix
	for p := range moved.AllSorted() {
		pfxs = append(pfxs, p)
		if len(pfxs) > linuxVpnPanelMaxTargetedConntrackKills {
			_ = d.backend.FlushConntrack()
			return
		}
	}
	for _, p := range pfxs {
		_ = d.backend.DeleteConntrackPrefix(p)
	}
}

func (d *linuxVpnOSDriver) disableFirewallLocked() error {
	if err := d.backend.DeleteNFTTable(linuxVpnPanelNFTTable); err != nil {
		if d.l != nil {
			d.l.Warn("Failed to delete Linux nftables vpn_panel table", "table", linuxVpnPanelNFTTable, "error", err)
		}
		return fmt.Errorf("delete nftables table %s: %w", linuxVpnPanelNFTTable, err)
	}
	_ = os.Remove(d.pfTokenPath())
	d.hasLastNFTPolicy = false
	d.hasLastDirectDynamic = false
	d.lastDirectDynamic = nil
	d.lastDefaultAction = ""
	d.lastPendingSync = false
	d.lastDirectAllowed = nil
	d.lastViaBlocked = nil
	d.state.NFTActive = false
	d.state.KillswitchOn = false
	d.state.IPv6Blocked = false
	return nil
}

func (d *linuxVpnOSDriver) reconcileUnderlayRoutesLocked(desired []netip.Prefix, gw netip.Addr, iface, tunDev string) error {
	snapshot, err := d.backend.QueryRoutes(tunDev, d.state.TunDev)
	if err != nil {
		return fmt.Errorf("query Linux routes: %w", err)
	}

	wantSet := make(map[string]struct{}, len(desired))
	for _, p := range desired {
		if isPrefixCoveredByDirectLinks(snapshot.DirectLinks, p) {
			continue
		}
		wantSet[p.Masked().String()] = struct{}{}
	}

	kept := make([]string, 0, len(d.state.UnderlayRoutes))
	present := make(map[string]struct{}, len(d.state.UnderlayRoutes))
	for _, old := range d.state.UnderlayRoutes {
		if _, keep := wantSet[old]; !keep {
			d.deleteUnderlayRouteLocked(old, snapshot)
			delete(d.state.UnderlayRouteGWs, old)
		} else {
			kept = append(kept, old)
			present[old] = struct{}{}
		}
	}
	d.state.UnderlayRoutes = kept

	gwStr := gw.String()
	if d.state.UnderlayRouteGWs == nil {
		d.state.UnderlayRouteGWs = make(map[string]string)
	}
	record := func(cidr string) {
		if _, ok := present[cidr]; !ok {
			d.state.UnderlayRoutes = append(d.state.UnderlayRoutes, cidr)
			present[cidr] = struct{}{}
		}
		d.state.UnderlayRouteGWs[cidr] = gwStr
	}

	for _, p := range desired {
		if isPrefixCoveredByDirectLinks(snapshot.DirectLinks, p) {
			continue
		}
		norm := p.Masked()
		cidr := norm.String()
		if linuxSnapshotHasExactOwnedUnderlayRoute(snapshot, norm, gw, iface) {
			record(cidr)
			continue
		}
		if err := d.backend.ReplaceUnderlayRoute(norm, gw, iface); err != nil {
			return fmt.Errorf("replace underlay route %s via %s dev %s: %w", cidr, gwStr, iface, err)
		}
		record(cidr)
	}
	return nil
}

func linuxSnapshotHasExactOwnedUnderlayRoute(snap linuxRouteSnapshot, dst netip.Prefix, gw netip.Addr, iface string) bool {
	for _, r := range snap.Routes {
		if r.IsDirect || r.Protocol != linuxVpnPanelRouteProto {
			continue
		}
		if r.Dst == dst && r.GW == gw && (iface == "" || r.Iface == iface) {
			return true
		}
	}
	return false
}

func (d *linuxVpnOSDriver) deleteUnderlayRouteLocked(cidr string, snapshot linuxRouteSnapshot) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.IsValid() || !p.Addr().Is4() {
		return
	}
	norm := p.Masked()
	if isExactDirectLink(snapshot.DirectLinks, norm) {
		return
	}
	var delGW netip.Addr
	if d.state.UnderlayRouteGWs != nil {
		if parsed, parseErr := netip.ParseAddr(d.state.UnderlayRouteGWs[cidr]); parseErr == nil && parsed.Is4() {
			delGW = parsed
		}
	}
	_ = d.backend.DeleteUnderlayRoute(norm, delGW)
}

func (d *linuxVpnOSDriver) reconcileTunnelRoutesLocked(req vpnOSApplyRequest) error {
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0
	if needTun {
		if err := d.backend.CheckLinkUp(req.TunDev); err != nil {
			return fmt.Errorf("tunnel interface %s is not up: %w", req.TunDev, err)
		}
	}

	// Preserve unchanged tunnel routes in-place while active on the same TUN
	// device so physical NIC switches never flap 0.0.0.0/1, 128.0.0.0/1, or split routes.
	sameTunDev := d.active && d.state.TunDev != "" && d.state.TunDev == req.TunDev
	if req.DefaultViaTunnel {
		if !(d.state.DefaultRoutes && sameTunDev) {
			for _, half := range []netip.Prefix{linuxSplitDefaultLow, linuxSplitDefaultHigh} {
				if err := d.backend.ReplaceTunnelRoute(half, req.TunDev); err != nil {
					return fmt.Errorf("replace split-default route %s via %s: %w", half, req.TunDev, err)
				}
				d.state.DefaultRoutes = true
			}
		}
	} else if d.state.DefaultRoutes {
		d.deleteDefaultTunnelRoutesLocked()
	}

	desired := normalizeIPv4Prefixes(req.SplitTunnelCIDRs, netip.Addr{})
	wantSet := make(map[string]struct{}, len(desired))
	for _, p := range desired {
		wantSet[p.String()] = struct{}{}
	}
	kept := make([]string, 0, len(d.state.TunnelRoutes))
	keptSet := make(map[string]struct{}, len(d.state.TunnelRoutes))
	for _, old := range d.state.TunnelRoutes {
		if _, keep := wantSet[old]; !keep {
			if p, err := netip.ParsePrefix(old); err == nil && p.IsValid() {
				_ = d.backend.DeleteTunnelRoute(p.Masked())
			}
		} else {
			kept = append(kept, old)
			keptSet[old] = struct{}{}
		}
	}
	d.state.TunnelRoutes = kept

	for _, p := range desired {
		cidr := p.String()
		if sameTunDev {
			if _, exists := keptSet[cidr]; exists {
				continue
			}
		}
		if err := d.backend.ReplaceTunnelRoute(p, req.TunDev); err != nil {
			return fmt.Errorf("replace split-tunnel route %s via %s: %w", cidr, req.TunDev, err)
		}
		d.state.TunnelRoutes = linuxRemoveRouteEntry(d.state.TunnelRoutes, cidr)
		d.state.TunnelRoutes = append(d.state.TunnelRoutes, cidr)
	}
	d.state.TunDev = req.TunDev
	return nil
}

func (d *linuxVpnOSDriver) deleteDefaultTunnelRoutesLocked() {
	_ = d.backend.DeleteTunnelRoute(linuxSplitDefaultLow)
	_ = d.backend.DeleteTunnelRoute(linuxSplitDefaultHigh)
	d.state.DefaultRoutes = false
}

func (d *linuxVpnOSDriver) reconcileDNSLocked(req vpnOSApplyRequest) error {
	if !req.ManageDNS || len(req.DNSServers) == 0 {
		if d.state.DNSModified {
			d.restoreDNSLocked()
		}
		return nil
	}

	applied := make([]string, 0, len(req.DNSServers))
	servers := make([]netip.Addr, 0, len(req.DNSServers))
	for _, ip := range req.DNSServers {
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		u := ip.Unmap()
		servers = append(servers, u)
		applied = append(applied, u.String())
	}
	if len(servers) == 0 {
		if d.state.DNSModified {
			d.restoreDNSLocked()
		}
		return nil
	}

	if d.backend.HasSystemdResolved() {
		return d.reconcileResolvedDNSLocked(req, servers, applied)
	}
	return d.reconcileResolvConfDNSLocked(servers, applied)
}

func (d *linuxVpnOSDriver) reconcileResolvedDNSLocked(req vpnOSApplyRequest, servers []netip.Addr, applied []string) error {
	targetIface := req.TunDev
	if !req.DefaultViaTunnel || targetIface == "" {
		targetIface = d.state.OrigIface
	}
	if !isSafeInterfaceName(targetIface) {
		return fmt.Errorf("cannot manage systemd-resolved DNS: invalid target interface %q", targetIface)
	}

	if d.state.DNSModified && d.state.DNSMode != linuxDNSModeResolved {
		d.restoreDNSLocked()
	}
	if d.state.DNSModified && d.state.DNSMode == linuxDNSModeResolved {
		if d.state.DNSIface != "" && d.state.DNSIface != targetIface {
			_ = d.backend.ResolvedRevert(d.state.DNSIface)
		} else if d.state.DNSIface == targetIface && d.state.DNSDomainRouting && !req.DefaultViaTunnel {
			// Clear previous `~.` routing domain cleanly before re-setting DNS without `~.`.
			_ = d.backend.ResolvedRevert(targetIface)
		}
	}

	if err := d.backend.ResolvedSetDNS(targetIface, servers, req.DefaultViaTunnel); err != nil {
		return fmt.Errorf("configure systemd-resolved DNS on %q: %w", targetIface, err)
	}
	d.state.DNSMode = linuxDNSModeResolved
	d.state.DNSIface = targetIface
	d.state.DNSDomainRouting = req.DefaultViaTunnel
	d.state.DNSModified = true
	d.state.AppliedDNS = applied
	return nil
}

func (d *linuxVpnOSDriver) reconcileResolvConfDNSLocked(servers []netip.Addr, applied []string) error {
	if d.state.DNSModified && d.state.DNSMode != linuxDNSModeResolvConf {
		d.restoreDNSLocked()
	}

	if !d.state.DNSModified {
		raw, symlinkTarget, err := d.backend.ReadResolvConf()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s before backup: %w", linuxVpnPanelResolvConfPath, err)
		}
		if symlinkTarget != "" {
			d.state.SavedResolvSymlink = symlinkTarget
			d.state.SavedResolvBackup = false
			_ = os.Remove(d.resolvBackupPath())
		} else if len(raw) > 0 || err == nil {
			if err := linuxWriteFileAtomic(d.resolvBackupPath(), raw, 0o600); err != nil {
				return fmt.Errorf("backup %s: %w", linuxVpnPanelResolvConfPath, err)
			}
			d.state.SavedResolvSymlink = ""
			d.state.SavedResolvBackup = true
		}
		d.state.SavedDNS = parseLinuxResolvConfNameservers(string(raw))
	}

	content := renderLinuxResolvConf(servers)
	if err := d.backend.WriteResolvConf([]byte(content)); err != nil {
		return fmt.Errorf("write %s: %w", linuxVpnPanelResolvConfPath, err)
	}
	d.state.DNSMode = linuxDNSModeResolvConf
	d.state.DNSIface = ""
	d.state.DNSDomainRouting = false
	d.state.DNSModified = true
	d.state.AppliedDNS = applied
	return nil
}

func (d *linuxVpnOSDriver) restoreDNSLocked() {
	if d.state.DNSModified {
		switch d.state.DNSMode {
		case linuxDNSModeResolved:
			if d.state.DNSIface != "" {
				_ = d.backend.ResolvedRevert(d.state.DNSIface)
			}
		case linuxDNSModeResolvConf:
			switch {
			case d.state.SavedResolvSymlink != "":
				_ = d.backend.RestoreResolvConfSymlink(d.state.SavedResolvSymlink)
			case d.state.SavedResolvBackup || linuxFileExists(d.resolvBackupPath()):
				if raw, err := os.ReadFile(d.resolvBackupPath()); err == nil {
					_ = d.backend.WriteResolvConf(raw)
				}
			case len(d.state.SavedDNS) > 0:
				var saved []netip.Addr
				for _, s := range d.state.SavedDNS {
					if ip, err := netip.ParseAddr(s); err == nil {
						saved = append(saved, ip.Unmap())
					}
				}
				if len(saved) > 0 {
					_ = d.backend.WriteResolvConf([]byte(renderLinuxResolvConf(saved)))
				}
			}
		}
	}
	_ = os.Remove(d.resolvBackupPath())
	d.state.DNSMode = ""
	d.state.DNSIface = ""
	d.state.DNSDomainRouting = false
	d.state.DNSModified = false
	d.state.AppliedDNS = nil
	d.state.SavedDNS = nil
	d.state.SavedResolvSymlink = ""
	d.state.SavedResolvBackup = false
}

func (d *linuxVpnOSDriver) Restore() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.restoreLocked()
}

func (d *linuxVpnOSDriver) restoreLocked() error {
	if !d.active && !linuxFileExists(d.statePath()) && !linuxFileExists(d.pfTokenPath()) &&
		!linuxFileExists(d.resolvBackupPath()) &&
		!d.state.NFTActive && !d.state.DefaultRoutes && !d.state.DNSModified &&
		len(d.state.UnderlayRoutes) == 0 && len(d.state.TunnelRoutes) == 0 {
		return nil
	}

	d.deleteDefaultTunnelRoutesLocked()
	for _, cidr := range d.state.TunnelRoutes {
		if p, err := netip.ParsePrefix(cidr); err == nil && p.IsValid() {
			_ = d.backend.DeleteTunnelRoute(p.Masked())
		}
	}

	snapshot, snapErr := d.backend.QueryRoutes(d.state.TunDev)
	for _, cidr := range d.state.UnderlayRoutes {
		d.deleteUnderlayRouteLocked(cidr, snapshot)
	}
	// Sweep any leftover proto 198 routes in RT_TABLE_MAIN (for example when
	// recovering after a truncated/corrupt os_state.json), never touching direct links.
	if snapErr == nil {
		for _, r := range snapshot.Routes {
			if r.IsDirect || r.Protocol != linuxVpnPanelRouteProto || !r.Dst.IsValid() {
				continue
			}
			if r.GW.IsValid() {
				if !isExactDirectLink(snapshot.DirectLinks, r.Dst) {
					_ = d.backend.DeleteUnderlayRoute(r.Dst, r.GW)
				}
			} else {
				_ = d.backend.DeleteTunnelRoute(r.Dst)
			}
		}
	}

	d.state.TunnelRoutes = nil
	d.state.UnderlayRoutes = nil
	d.state.UnderlayRouteGWs = nil

	d.restoreDNSLocked()
	if err := d.disableFirewallLocked(); err != nil {
		d.lastError = err.Error()
		// Keep pf.token and os_state.json on disk so a subsequent Recover()/Restore()
		// still knows the nftables table remains active.
		if linuxFileExists(d.statePath()) || d.state.NFTActive {
			_ = d.persistStateLocked()
		}
		return err
	}
	_ = os.Remove(d.statePath())

	d.active = false
	d.hasLastApplied = false
	d.lastAppliedReq = vpnOSApplyRequest{}
	d.lastAppliedPolicy = vpnOSRoutePolicy{}
	d.state = linuxPersistedState{}
	return nil
}

func (d *linuxVpnOSDriver) Status() vpnOSStatus {
	d.mu.Lock()
	st := vpnOSStatus{
		Supported:           true,
		KillswitchSupported: d.backend.HasNFT(),
		DNSSupported:        true,
		ActiveGW:            d.state.OrigGW,
		ActiveIface:         d.state.OrigIface,
		KillswitchActive:    d.state.KillswitchOn,
		IPv6Blocked:         d.state.IPv6Blocked,
		DNSActive:           d.state.DNSModified,
		AppliedDNS:          slices.Clone(d.state.AppliedDNS),
		LastError:           d.lastError,
	}
	active := d.active
	tunDev := d.state.TunDev
	backend := d.backend
	d.mu.Unlock()

	if st.AppliedDNS == nil {
		st.AppliedDNS = []string{}
	}
	if !active && st.ActiveGW == "" {
		if gw, iface, err := backend.ProbePhysicalGateway(tunDev); err == nil && gw.IsValid() {
			st.ActiveGW = gw.String()
			st.ActiveIface = iface
		}
	}
	return st
}

func (d *linuxVpnOSDriver) ProbePhysicalGateway() (string, string, bool) {
	d.mu.Lock()
	tunDev := d.state.TunDev
	backend := d.backend
	d.mu.Unlock()

	gw, iface, err := backend.ProbePhysicalGateway(tunDev)
	if err != nil || !gw.IsValid() || !gw.Is4() || iface == "" || iface == "lo" || (tunDev != "" && iface == tunDev) {
		return "", "", false
	}
	return gw.String(), iface, true
}

func (d *linuxVpnOSDriver) CheckExternalIP(ctx context.Context) vpnExternalIPResult {
	return checkExternalIP(ctx, defaultExternalIPEndpoints)
}

func (d *linuxVpnOSDriver) ensureStateDir() error {
	if err := os.MkdirAll(d.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state_dir %q: %w", d.stateDir, err)
	}
	return os.Chmod(d.stateDir, 0o700)
}

func (d *linuxVpnOSDriver) persistStateLocked() error {
	raw, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		return err
	}
	return linuxWriteFileAtomic(d.statePath(), raw, 0o600)
}

// generateLinuxNFTRuleset renders a deterministic, idempotent, atomic nftables
// ruleset for table inet nebula_vpn_panel.
//
// The output chain is intentionally stateless (no blanket ct state established,related accept)
// so policy transitions (direct -> via or direct -> exit) immediately drop disallowed
// outbound packets on existing sockets without conntrack leak.
func generateLinuxNFTRuleset(cfg linuxNFTConfig) (string, error) {
	if !isSafeInterfaceName(cfg.TunDev) {
		return "", fmt.Errorf("invalid tunnel device name %q", cfg.TunDev)
	}
	if !cfg.Killswitch && !cfg.BlockIPv6 {
		return "", errors.New("nftables ruleset requested with neither killswitch nor IPv6 block enabled")
	}
	if cfg.DefaultAction == "direct" && !cfg.BlockIPv6 {
		return "", errors.New("Linux nftables under default_action \"direct\" requires BlockIPv6=true")
	}
	if err := rejectZeroPrefixes("bypass_nets", cfg.BypassCIDRs); err != nil {
		return "", err
	}
	if err := rejectZeroPrefixes("nebula_peers", cfg.PeerCIDRs); err != nil {
		return "", err
	}
	if err := rejectZeroPrefixes("direct_nets", cfg.DirectNets); err != nil {
		return "", err
	}
	if err := rejectZeroPrefixes("via_static_nets", cfg.ViaStaticNets); err != nil {
		return "", err
	}
	if err := rejectZeroPrefixes("via_nets", cfg.ViaNets); err != nil {
		return "", err
	}
	if err := rejectZeroPrefixes("direct_dynamic", cfg.DirectDynamicNets); err != nil {
		return "", err
	}

	includeV6 := !cfg.BlockIPv6
	bypassV4, bypassV6 := linuxSplitPrefixesByFamily(normalizePrefixes(cfg.BypassCIDRs, cfg.UnderlayGW, includeV6))
	peersV4, peersV6 := linuxSplitPrefixesByFamily(normalizePrefixes(cfg.PeerCIDRs, netip.Addr{}, includeV6))
	viaStaticV4, viaStaticV6 := linuxSplitPrefixesByFamily(normalizePrefixes(cfg.ViaStaticNets, netip.Addr{}, includeV6))
	directDynV4, directDynV6 := linuxSplitPrefixesByFamily(normalizePrefixes(cfg.DirectDynamicNets, netip.Addr{}, includeV6))
	directV4, directV6 := linuxSplitPrefixesByFamily(normalizePrefixes(cfg.DirectNets, netip.Addr{}, includeV6))
	viaV4, viaV6 := linuxSplitPrefixesByFamily(normalizePrefixes(cfg.ViaNets, netip.Addr{}, includeV6))

	var b strings.Builder
	b.WriteString("# Auto-generated by nebula vpn_panel\n")
	fmt.Fprintf(&b, "table inet %s\n", linuxVpnPanelNFTTable)
	fmt.Fprintf(&b, "delete table inet %s\n", linuxVpnPanelNFTTable)
	fmt.Fprintf(&b, "table inet %s {\n", linuxVpnPanelNFTTable)

	if cfg.Killswitch {
		linuxWriteNFTSet(&b, "bypass_v4", "ipv4_addr", bypassV4)
		linuxWriteNFTSet(&b, "bypass_v6", "ipv6_addr", bypassV6)
		linuxWriteNFTSet(&b, "peers_v4", "ipv4_addr", peersV4)
		linuxWriteNFTSet(&b, "peers_v6", "ipv6_addr", peersV6)
		linuxWriteNFTSet(&b, "via_static_v4", "ipv4_addr", viaStaticV4)
		linuxWriteNFTSet(&b, "via_static_v6", "ipv6_addr", viaStaticV6)
		linuxWriteNFTSet(&b, "direct_dyn_v4", "ipv4_addr", directDynV4)
		linuxWriteNFTSet(&b, "direct_dyn_v6", "ipv6_addr", directDynV6)
		linuxWriteNFTSet(&b, "direct_v4", "ipv4_addr", directV4)
		linuxWriteNFTSet(&b, "direct_v6", "ipv6_addr", directV6)
		linuxWriteNFTSet(&b, "via_v4", "ipv4_addr", viaV4)
		linuxWriteNFTSet(&b, "via_v6", "ipv6_addr", viaV6)
	}

	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority -10; policy accept;\n")
	// 1. Always allow loopback traffic (local services, systemd-resolved stub 127.0.0.53).
	b.WriteString("\t\toifname \"lo\" accept\n")

	if !cfg.Killswitch {
		// Minimal IPv6-only blocking mode.
		fmt.Fprintf(&b, "\t\toifname %q meta nfproto ipv6 drop\n", cfg.TunDev)
		b.WriteString("\t\tmeta nfproto ipv6 drop\n")
		b.WriteString("\t}\n")
		b.WriteString("}\n")
		return b.String(), nil
	}

	// 2. IPv6 block (before tunnel accept to guarantee zero IPv6 leak).
	if cfg.BlockIPv6 {
		fmt.Fprintf(&b, "\t\toifname %q meta nfproto ipv6 drop\n", cfg.TunDev)
		b.WriteString("\t\tmeta nfproto ipv6 drop\n")
	}

	// 3. Allow traffic on the Nebula TUN interface.
	fmt.Fprintf(&b, "\t\toifname %q meta nfproto ipv4 accept\n", cfg.TunDev)
	if !cfg.BlockIPv6 {
		fmt.Fprintf(&b, "\t\toifname %q meta nfproto ipv6 accept\n", cfg.TunDev)
	}

	// 4. Allow DHCPv4 client renewals so physical underlay stays alive.
	b.WriteString("\t\tmeta nfproto ipv4 udp sport 68 udp dport 67 accept\n")

	// 5. bypass_nets (LAN / physical gateway / explicit host bypass).
	if len(bypassV4) > 0 {
		b.WriteString("\t\tip daddr @bypass_v4 accept\n")
	}
	if !cfg.BlockIPv6 && len(bypassV6) > 0 {
		b.WriteString("\t\tip6 daddr @bypass_v6 accept\n")
	}

	// 6. nebula_peers (MUST come before via_static_nets and via_nets).
	if len(peersV4) > 0 {
		b.WriteString("\t\tip daddr @peers_v4 accept\n")
	}
	if !cfg.BlockIPv6 && len(peersV6) > 0 {
		b.WriteString("\t\tip6 daddr @peers_v6 accept\n")
	}

	// 6b. Root-only DNS pass for mesh_dns direct_upstreams over physical NIC.
	directDNSv4, directDNSv6 := normalizePFDirectDNSUpstreams(cfg.DirectDNSUpstreams, !cfg.BlockIPv6)
	if len(directDNSv4) > 0 {
		fmt.Fprintf(&b, "\t\toifname != %q ip daddr { %s } meta l4proto { udp, tcp } th dport 53 meta skuid 0 accept\n", cfg.TunDev, joinAddrStrings(directDNSv4))
	}
	if !cfg.BlockIPv6 && len(directDNSv6) > 0 {
		fmt.Fprintf(&b, "\t\toifname != %q ip6 daddr { %s } meta l4proto { udp, tcp } th dport 53 meta skuid 0 accept\n", cfg.TunDev, joinAddrStrings(directDNSv6))
	}

	// 7. Layer 3 static via prefixes + pinned DNS servers (block physical leak).
	if len(viaStaticV4) > 0 {
		b.WriteString("\t\tip daddr @via_static_v4 drop\n")
	}
	if !cfg.BlockIPv6 && len(viaStaticV6) > 0 {
		b.WriteString("\t\tip6 daddr @via_static_v6 drop\n")
	}

	// 8. Layer 4 dynamic direct entries.
	if len(directDynV4) > 0 {
		b.WriteString("\t\tip daddr @direct_dyn_v4 accept\n")
	}
	if !cfg.BlockIPv6 && len(directDynV6) > 0 {
		b.WriteString("\t\tip6 daddr @direct_dyn_v6 accept\n")
	}

	// 9. Layer 5 active direct route_sets (+ userspace static direct).
	if len(directV4) > 0 {
		b.WriteString("\t\tip daddr @direct_v4 accept\n")
	}
	if !cfg.BlockIPv6 && len(directV6) > 0 {
		b.WriteString("\t\tip6 daddr @direct_v6 accept\n")
	}

	// 10. Layer 5 via/drop route_sets (block physical leak).
	if len(viaV4) > 0 {
		b.WriteString("\t\tip daddr @via_v4 drop\n")
	}
	if !cfg.BlockIPv6 && len(viaV6) > 0 {
		b.WriteString("\t\tip6 daddr @via_v6 drop\n")
	}

	// 11. Fail-closed catch-all: always on under exit/drop, and on under direct
	// when pending_sync or direct suppression is active.
	if cfg.DefaultAction != "direct" || cfg.PendingSync {
		b.WriteString("\t\tdrop\n")
	}

	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func linuxSplitPrefixesByFamily(pfxs []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range pfxs {
		if !p.IsValid() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p.Masked())
		} else if p.Addr().Is6() {
			v6 = append(v6, p.Masked())
		}
	}
	return v4, v6
}

func linuxWriteNFTSet(b *strings.Builder, name, addrType string, pfxs []netip.Prefix) {
	if len(pfxs) == 0 {
		return
	}
	fmt.Fprintf(b, "\tset %s {\n", name)
	fmt.Fprintf(b, "\t\ttype %s\n", addrType)
	b.WriteString("\t\tflags interval\n")
	b.WriteString("\t\tauto-merge\n")
	b.WriteString("\t\telements = { ")
	for i, p := range pfxs {
		if i > 0 {
			if i%8 == 0 {
				b.WriteString(",\n\t\t             ")
			} else {
				b.WriteString(", ")
			}
		}
		if p.Bits() == p.Addr().BitLen() {
			b.WriteString(p.Addr().String())
		} else {
			b.WriteString(p.String())
		}
	}
	b.WriteString(" }\n")
	b.WriteString("\t}\n")
}

// linuxResolvConfUsesResolved reports whether /etc/resolv.conf delegates to
// systemd-resolved (either via symlink into systemd/resolve or via 127.0.0.53 stub).
func linuxResolvConfUsesResolved(symlinkTarget, content string) bool {
	lowerTarget := strings.ToLower(symlinkTarget)
	if strings.Contains(lowerTarget, "systemd/resolve") || strings.Contains(lowerTarget, "systemd/resolv.conf") {
		return true
	}
	for _, ns := range parseLinuxResolvConfNameservers(content) {
		if ns == "127.0.0.53" {
			return true
		}
	}
	return false
}

func parseLinuxResolvConfNameservers(content string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil || !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		s := ip.Unmap().String()
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func renderLinuxResolvConf(servers []netip.Addr) string {
	var b strings.Builder
	b.WriteString("# Auto-generated by nebula vpn_panel\n")
	for _, ip := range servers {
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		fmt.Fprintf(&b, "nameserver %s\n", ip.Unmap().String())
	}
	return b.String()
}

func isLinuxNFTNotFoundErr(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "no such file or directory") || strings.Contains(lower, "does not exist")
}

func linuxWriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func linuxReadPFToken(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func linuxFileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func linuxRemoveRouteEntry(routes []string, target string) []string {
	return slices.DeleteFunc(routes, func(s string) bool { return s == target })
}
