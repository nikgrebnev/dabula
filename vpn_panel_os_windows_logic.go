package nebula

import (
	"context"
	"encoding/binary"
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
)

const (
	winStateName       = "os_state.json"
	winPFTokenPrefix   = "wfp:"
	winMaxAliasLen     = 256
	winRouteMetric     = uint32(5)
	winMaxWFPChunkSize = 512

	// Deterministic GUIDs for the persistent WFP provider and sublayer so
	// Always-On killswitch rules survive daemon restarts and Recover/Restore can
	// always tear them down even when os_state.json is missing or corrupt.
	winWFPProviderGUIDString = "6f4e8b21-9c3d-4a7e-b1f0-5a2d7e9c4b01"
	winWFPSublayerGUIDString = "6f4e8b22-9c3d-4a7e-b1f0-5a2d7e9c4b02"
	winWFPSublayerWeight     = uint16(0xFFFF)

	// Explicitly ordered WFP filter weights (highest weight wins within our sublayer).
	// Precedence matches macOS PF (vpn_panel_pf.go) top-to-bottom.
	winWFPWeightLoopback      uint8 = 15
	winWFPWeightBlockIPv6     uint8 = 14
	winWFPWeightTunPermit     uint8 = 13
	winWFPWeightDHCP          uint8 = 12
	winWFPWeightBypass        uint8 = 11
	winWFPWeightNebulaPeers   uint8 = 10
	winWFPWeightDirectDNS     uint8 = 9
	winWFPWeightViaStatic     uint8 = 8
	winWFPWeightDirectDynamic uint8 = 7
	winWFPWeightDirectNets    uint8 = 6
	winWFPWeightViaNets       uint8 = 5
	winWFPWeightCatchAll      uint8 = 1
)

type winWFPLayer uint8

const (
	winWFPLayerConnectV4 winWFPLayer = iota + 1
	winWFPLayerRecvAcceptV4
	winWFPLayerConnectV6
	winWFPLayerRecvAcceptV6
)

type winWFPAction uint8

const (
	winWFPActionPermit winWFPAction = iota + 1
	winWFPActionBlock
)

type winWFPRuleKind uint8

const (
	winWFPRuleLoopback winWFPRuleKind = iota + 1
	winWFPRuleBlockAll
	winWFPRuleInterface
	winWFPRuleDHCPv4
	winWFPRuleRemotePrefixes
	winWFPRuleDirectDNS
)

// winWFPRule is a single platform-neutral WFP filter descriptor planned by
// buildWindowsWFPFilterSpec and realized into FWPM_FILTER0 by the Windows backend.
type winWFPRule struct {
	Name       string
	Layer      winWFPLayer
	Action     winWFPAction
	Weight     uint8
	Kind       winWFPRuleKind
	IfLUID     uint64
	Protocol   uint8
	RemotePort uint16
	Prefixes   []netip.Prefix
}

// winWFPFilterSpec holds the complete, deterministic WFP filter plan for one Apply.
type winWFPFilterSpec struct {
	TunDev        string
	TunLUID       uint64
	Killswitch    bool
	BlockIPv6     bool
	DefaultAction string
	PendingSync   bool
	Rules         []winWFPRule
}

type winPhysicalGateway struct {
	GW      netip.Addr
	LUID    uint64
	IfIndex uint32
	Alias   string
	Desc    string
}

type winInterfaceInfo struct {
	LUID    uint64
	IfIndex uint32
	Alias   string
	Desc    string
	Up      bool
}

type winIPv4Route struct {
	LUID        uint64
	Destination netip.Prefix
	NextHop     netip.Addr
	Metric      uint32
	OnLink      bool
	Loopback    bool
}

type winDNSConfig struct {
	Servers []netip.Addr
	WasDHCP bool
}

// windowsOSBackend abstracts Windows OS APIs (winipcfg, fwpuclnt.dll, dnsapi.dll)
// so all driver state-machine, routing, DNS, and WFP planning logic can be tested
// deterministically on any host OS.
type windowsOSBackend interface {
	IsAdmin() bool
	ResolveInterface(alias string) (winInterfaceInfo, error)
	ProbePhysicalGateway(excludeLUID uint64, excludeAlias string) (winPhysicalGateway, error)
	ListIPv4Routes() ([]winIPv4Route, error)
	AddIPv4Route(luid uint64, dst netip.Prefix, nextHop netip.Addr, metric uint32) error
	DeleteIPv4Route(luid uint64, dst netip.Prefix, nextHop netip.Addr) error
	GetIPv4DNS(luid uint64) (winDNSConfig, error)
	SetIPv4DNS(luid uint64, servers []netip.Addr) error
	FlushIPv4DNS(luid uint64) error
	FlushResolverCache() error
	ApplyWFP(spec winWFPFilterSpec) error
	RemoveWFP() error
}

type winOwnedRoute struct {
	LUID    uint64 `json:"luid"`
	NextHop string `json:"nextHop"`
}

type windowsPersistedState struct {
	OrigGW           string                   `json:"origGW,omitempty"`
	OrigIface        string                   `json:"origIface,omitempty"`
	OrigService      string                   `json:"origService,omitempty"`
	OrigLUID         uint64                   `json:"origLUID,omitempty"`
	SavedDNS         []string                 `json:"savedDNS,omitempty"`
	SavedDNSEmpty    bool                     `json:"savedDNSEmpty,omitempty"`
	DNSModified      bool                     `json:"dnsModified,omitempty"`
	DNSLUID          uint64                   `json:"dnsLUID,omitempty"`
	TunDNSModified   bool                     `json:"tunDNSModified,omitempty"`
	TunDNSLUID       uint64                   `json:"tunDNSLUID,omitempty"`
	AppliedDNS       []string                 `json:"appliedDNS,omitempty"`
	UnderlayRoutes   []string                 `json:"underlayRoutes,omitempty"`
	UnderlayRouteMap map[string]winOwnedRoute `json:"underlayRouteMap,omitempty"`
	TunnelRoutes     []string                 `json:"tunnelRoutes,omitempty"`
	DefaultRoutes    bool                     `json:"defaultRoutes,omitempty"`
	TunDev           string                   `json:"tunDev,omitempty"`
	TunLUID          uint64                   `json:"tunLUID,omitempty"`
	WFPActive        bool                     `json:"wfpActive,omitempty"`
	KillswitchOn     bool                     `json:"killswitchOn,omitempty"`
	IPv6Blocked      bool                     `json:"ipv6Blocked,omitempty"`
}

func (s windowsPersistedState) clone() windowsPersistedState {
	s.SavedDNS = slices.Clone(s.SavedDNS)
	s.AppliedDNS = slices.Clone(s.AppliedDNS)
	s.UnderlayRoutes = slices.Clone(s.UnderlayRoutes)
	s.UnderlayRouteMap = maps.Clone(s.UnderlayRouteMap)
	s.TunnelRoutes = slices.Clone(s.TunnelRoutes)
	return s
}

func backfillWindowsUnderlayRouteMap(s *windowsPersistedState) {
	if len(s.UnderlayRoutes) == 0 || len(s.UnderlayRouteMap) > 0 || s.OrigGW == "" || s.OrigLUID == 0 {
		return
	}
	gw, err := netip.ParseAddr(s.OrigGW)
	if err != nil || !gw.Is4() {
		return
	}
	s.UnderlayRouteMap = make(map[string]winOwnedRoute, len(s.UnderlayRoutes))
	entry := winOwnedRoute{LUID: s.OrigLUID, NextHop: gw.String()}
	for _, cidr := range s.UnderlayRoutes {
		s.UnderlayRouteMap[cidr] = entry
	}
}

type windowsVpnOSDriver struct {
	l        *slog.Logger
	stateDir string
	backend  windowsOSBackend

	mu                   sync.Mutex
	active               bool
	hasLastApplied       bool
	hasLastDirectDynamic bool
	lastDirectDynamic    []netip.Prefix
	lastAppliedReq       vpnOSApplyRequest
	lastAppliedPolicy    vpnOSRoutePolicy
	state                windowsPersistedState
	lastError            string
}

var (
	_ vpnOSDriver              = (*windowsVpnOSDriver)(nil)
	_ vpnOSRoutePolicyDriver   = (*windowsVpnOSDriver)(nil)
	_ vpnOSDirectDynamicSyncer = (*windowsVpnOSDriver)(nil)
)

func newWindowsVpnOSDriverWithBackend(l *slog.Logger, stateDir string, backend windowsOSBackend) *windowsVpnOSDriver {
	if l == nil {
		l = slog.Default()
	}
	if strings.TrimSpace(stateDir) == "" {
		stateDir = defaultVpnPanelStateDir()
	}
	return &windowsVpnOSDriver{
		l:        l,
		stateDir: stateDir,
		backend:  backend,
	}
}

func (d *windowsVpnOSDriver) Capabilities() vpnOSCapabilities {
	return vpnOSCapabilities{
		Supported:           true,
		KillswitchSupported: true,
		DNSSupported:        true,
		RouteSupported:      true,
	}
}

func (d *windowsVpnOSDriver) pfTokenPath() string {
	return filepath.Join(d.stateDir, vpnPanelPFTokenFile)
}

func (d *windowsVpnOSDriver) statePath() string {
	return filepath.Join(d.stateDir, winStateName)
}

// Recover inspects stateDir for leftover artifacts from an unclean shutdown and
// cleanly releases any persisted WFP filters, routes, and DNS changes.
func (d *windowsVpnOSDriver) Recover() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	hasState := winFileExists(d.statePath())
	hasToken := winFileExists(d.pfTokenPath())
	if !hasState && !hasToken {
		// Even if state files were deleted, an elevated recovery removes any
		// orphaned persistent WFP filters belonging to our deterministic GUIDs.
		if d.backend.IsAdmin() {
			if err := d.backend.RemoveWFP(); err != nil {
				return fmt.Errorf("remove orphaned Windows WFP filters: %w", err)
			}
		}
		return nil
	}
	if !d.backend.IsAdmin() {
		return errors.New("Windows vpn_panel recovery requires Administrator or SYSTEM privileges")
	}
	d.l.Warn("Recovering leftover Windows vpn_panel OS state from previous run", "stateDir", d.stateDir)

	var saved windowsPersistedState
	if hasState {
		if raw, err := os.ReadFile(d.statePath()); err == nil {
			_ = json.Unmarshal(raw, &saved)
			backfillWindowsUnderlayRouteMap(&saved)
		}
	}
	d.state = saved
	d.active = true
	return d.restoreLocked()
}

func (d *windowsVpnOSDriver) Apply(req vpnOSApplyRequest) error {
	return d.ApplyWithPolicy(req, vpnOSRoutePolicy{})
}

func (d *windowsVpnOSDriver) ApplyWithPolicy(req vpnOSApplyRequest, policy vpnOSRoutePolicy) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	// Under default_action: direct, host routes are IPv4-only, so always enforce
	// IPv6 blocking via WFP to prevent physical IPv6 bypass.
	if policy.DefaultAction == "direct" {
		req.BlockIPv6 = true
	}

	if req.isEmpty() {
		return d.restoreLocked()
	}
	if !d.backend.IsAdmin() {
		err := errors.New("Windows routing, WFP killswitch, and DNS changes require Administrator or SYSTEM privileges")
		d.lastError = err.Error()
		return err
	}
	if err := validateWindowsApplyTunDev(req); err != nil {
		d.lastError = err.Error()
		return err
	}

	wasActive := d.active
	hadToken := readWinPFToken(d.pfTokenPath()) != ""
	if !d.active {
		d.adoptPersistedStateLocked()
	}
	prevState := d.state.clone()

	var tunInfo winInterfaceInfo
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0 || req.Killswitch || req.BlockIPv6
	if needTun {
		var err error
		tunInfo, err = d.backend.ResolveInterface(req.TunDev)
		if err != nil {
			d.lastError = err.Error()
			return fmt.Errorf("resolve tunnel interface %q: %w", req.TunDev, err)
		}
		if !tunInfo.Up {
			err := fmt.Errorf("tunnel interface %q is not up", req.TunDev)
			d.lastError = err.Error()
			return err
		}
	}

	if err := d.refreshUnderlayLocked(tunInfo.LUID, req.TunDev); err != nil {
		d.lastError = err.Error()
		return err
	}
	if err := d.ensureStateDir(); err != nil {
		d.lastError = err.Error()
		return err
	}

	if err := d.applySequenceLocked(req, policy, tunInfo); err != nil {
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

func (d *windowsVpnOSDriver) adoptPersistedStateLocked() {
	raw, err := os.ReadFile(d.statePath())
	if err != nil {
		return
	}
	var saved windowsPersistedState
	if err := json.Unmarshal(raw, &saved); err == nil {
		backfillWindowsUnderlayRouteMap(&saved)
		d.state = saved
	}
}

func (d *windowsVpnOSDriver) rollbackToLastAppliedLocked(prevState windowsPersistedState, keepFailClosed bool) {
	if d.hasLastApplied && !d.lastAppliedReq.isEmpty() {
		var tunInfo winInterfaceInfo
		needTun := d.lastAppliedReq.DefaultViaTunnel || len(d.lastAppliedReq.SplitTunnelCIDRs) > 0 || d.lastAppliedReq.Killswitch || d.lastAppliedReq.BlockIPv6
		resolveOK := true
		if needTun {
			info, err := d.backend.ResolveInterface(d.lastAppliedReq.TunDev)
			if err != nil || !info.Up {
				resolveOK = false
			} else {
				tunInfo = info
			}
		}
		if resolveOK {
			if err := d.applySequenceLocked(d.lastAppliedReq, d.lastAppliedPolicy, tunInfo); err == nil {
				_ = d.persistStateLocked()
				return
			} else if keepFailClosed {
				d.l.Warn("Failed to re-apply previous Windows vpn_panel state; staying fail-closed", "error", err)
			} else {
				d.l.Warn("Failed to re-apply previous Windows vpn_panel state; restoring host defaults", "error", err)
			}
		}
	}
	if keepFailClosed {
		d.restoreFailClosedStateLocked(prevState)
		return
	}
	_ = d.restoreLocked()
}

func (d *windowsVpnOSDriver) restoreFailClosedStateLocked(prevState windowsPersistedState) {
	cur := d.state
	d.state = prevState
	d.state.UnderlayRoutes = cur.UnderlayRoutes
	d.state.UnderlayRouteMap = cur.UnderlayRouteMap
	d.state.TunnelRoutes = cur.TunnelRoutes
	d.state.DefaultRoutes = cur.DefaultRoutes
	d.state.TunDev = cur.TunDev
	d.state.TunLUID = cur.TunLUID
	d.state.WFPActive = cur.WFPActive
	d.state.KillswitchOn = cur.KillswitchOn
	d.state.IPv6Blocked = cur.IPv6Blocked
	d.state.DNSModified = cur.DNSModified
	d.state.DNSLUID = cur.DNSLUID
	d.state.TunDNSModified = cur.TunDNSModified
	d.state.TunDNSLUID = cur.TunDNSLUID
	d.state.SavedDNS = cur.SavedDNS
	d.state.SavedDNSEmpty = cur.SavedDNSEmpty
	d.state.AppliedDNS = cur.AppliedDNS
	if d.state.WFPActive || len(d.state.UnderlayRoutes) > 0 || len(d.state.TunnelRoutes) > 0 || d.state.DefaultRoutes || d.state.DNSModified || d.state.TunDNSModified {
		_ = d.persistStateLocked()
	}
}

func (d *windowsVpnOSDriver) applySequenceLocked(req vpnOSApplyRequest, policy vpnOSRoutePolicy, tunInfo winInterfaceInfo) error {
	if err := validateWindowsApplyTunDev(req); err != nil {
		return err
	}
	origGW, err := netip.ParseAddr(d.state.OrigGW)
	if err != nil || !origGW.Is4() {
		return fmt.Errorf("invalid saved physical gateway %q", d.state.OrigGW)
	}
	if d.state.OrigLUID == 0 {
		return fmt.Errorf("%w: missing physical interface LUID", errNoPhysicalGateway)
	}

	// Step 1: Activate or atomically replace WFP killswitch / IPv6 block FIRST (fail-closed).
	if err := d.applyWFPLocked(req, policy, origGW, tunInfo.LUID); err != nil {
		return err
	}

	// Step 2: Reconcile underlay routes on physical NIC (bypass + Nebula peers; split-direct only if not userspace direct_mode).
	var underlayDirect []netip.Prefix
	if policy.DirectMode != "userspace" {
		underlayDirect = req.SplitDirectCIDRs
	}
	underlayTargets := mergePrefixes(req.BypassCIDRs, req.UnderlayPeers, underlayDirect, false)
	if err := d.reconcileUnderlayRoutesLocked(underlayTargets, d.state.OrigLUID, origGW, tunInfo.LUID); err != nil {
		return err
	}

	// Step 3: Persist os_state.json atomically before mutating tunnel routes or DNS.
	if err := d.persistStateLocked(); err != nil {
		return err
	}

	// Step 4: Reconcile split-default and split-tunnel routes on TUN LUID.
	if err := d.reconcileTunnelRoutesLocked(req, tunInfo); err != nil {
		return err
	}

	// Step 5: Reconcile DNS servers and flush Windows DNS resolver cache.
	if err := d.reconcileDNSLocked(req, tunInfo.LUID); err != nil {
		return err
	}
	return nil
}

func (d *windowsVpnOSDriver) refreshUnderlayLocked(tunLUID uint64, tunDev string) error {
	excludeLUID := tunLUID
	if excludeLUID == 0 {
		excludeLUID = d.state.TunLUID
	}
	excludeAlias := tunDev
	if excludeAlias == "" {
		excludeAlias = d.state.TunDev
	}
	gwInfo, err := d.backend.ProbePhysicalGateway(excludeLUID, excludeAlias)
	if err != nil {
		return fmt.Errorf("%w: %v", errNoPhysicalGateway, err)
	}
	if !gwInfo.GW.IsValid() || !gwInfo.GW.Is4() || gwInfo.LUID == 0 || (excludeLUID != 0 && gwInfo.LUID == excludeLUID) {
		return fmt.Errorf("%w (got gw=%q luid=%d alias=%q)", errNoPhysicalGateway, gwInfo.GW, gwInfo.LUID, gwInfo.Alias)
	}

	// If physical interface LUID changed while DNS was modified on the previous
	// adapter, restore DNS on the previous LUID before switching so it is never orphaned.
	if d.state.OrigLUID != 0 && gwInfo.LUID != d.state.OrigLUID {
		if d.state.DNSModified {
			d.restorePhysicalDNSLocked()
		} else {
			d.state.SavedDNS = nil
			d.state.SavedDNSEmpty = false
		}
	}

	d.state.OrigGW = gwInfo.GW.String()
	d.state.OrigLUID = gwInfo.LUID
	d.state.OrigIface = gwInfo.Alias
	svc := gwInfo.Desc
	if svc == "" {
		svc = gwInfo.Alias
	}
	d.state.OrigService = svc
	return nil
}

func (d *windowsVpnOSDriver) applyWFPLocked(req vpnOSApplyRequest, policy vpnOSRoutePolicy, origGW netip.Addr, tunLUID uint64) error {
	if policy.DefaultAction == "direct" {
		req.BlockIPv6 = true
	}
	if !req.Killswitch && !req.BlockIPv6 {
		if d.state.WFPActive || winFileExists(d.pfTokenPath()) {
			if err := d.disableWFPLocked(); err != nil {
				return err
			}
		}
		return nil
	}

	wasWFPActive := d.state.WFPActive || readWinPFToken(d.pfTokenPath()) != ""
	spec, err := buildWindowsWFPFilterSpec(req, policy, origGW, tunLUID)
	if err != nil {
		return fmt.Errorf("plan Windows WFP rules: %w", err)
	}
	if err := d.backend.ApplyWFP(spec); err != nil {
		return fmt.Errorf("apply Windows WFP filters: %w", err)
	}
	tokenBody := []byte(winPFTokenPrefix + winWFPProviderGUIDString + "\n")
	if err := winWriteFileAtomic(d.pfTokenPath(), tokenBody, 0o600); err != nil {
		if !wasWFPActive {
			_ = d.backend.RemoveWFP()
		}
		return fmt.Errorf("write WFP token: %w", err)
	}
	d.state.WFPActive = true
	d.state.KillswitchOn = req.Killswitch
	d.state.IPv6Blocked = req.BlockIPv6
	if req.Killswitch {
		directDyn := normalizePrefixes(policy.DirectDynamicNets, netip.Addr{}, !req.BlockIPv6)
		d.hasLastDirectDynamic = len(directDyn) > 0
		d.lastDirectDynamic = slices.Clone(directDyn)
	} else {
		d.hasLastDirectDynamic = false
		d.lastDirectDynamic = nil
	}
	return nil
}

// SyncDirectDynamic atomically updates WFP filters for dynamic direct prefixes
// using the cached applied request and policy without touching routes or DNS.
func (d *windowsVpnOSDriver) SyncDirectDynamic(prefixes []netip.Prefix) error {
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

	if err := d.applyWFPLocked(d.lastAppliedReq, updatedPolicy, origGW, d.state.TunLUID); err != nil {
		d.lastError = err.Error()
		return err
	}

	d.lastAppliedPolicy = updatedPolicy
	d.lastError = ""
	return nil
}

func (d *windowsVpnOSDriver) disableWFPLocked() error {
	err := d.backend.RemoveWFP()
	if err != nil {
		return fmt.Errorf("remove Windows WFP filters: %w", err)
	}
	_ = os.Remove(d.pfTokenPath())
	d.hasLastDirectDynamic = false
	d.lastDirectDynamic = nil
	d.state.WFPActive = false
	d.state.KillswitchOn = false
	d.state.IPv6Blocked = false
	return nil
}

func (d *windowsVpnOSDriver) reconcileUnderlayRoutesLocked(desired []netip.Prefix, origLUID uint64, origGW netip.Addr, tunLUID uint64) error {
	routes, err := d.backend.ListIPv4Routes()
	if err != nil {
		return fmt.Errorf("list IPv4 routes: %w", err)
	}
	directLinks, existing := summarizeWindowsRoutes(routes, tunLUID)

	wantSet := make(map[string]struct{}, len(desired))
	for _, p := range desired {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 {
			continue
		}
		norm := p.Masked()
		if isPrefixCoveredByDirectLinks(directLinks, norm) {
			continue
		}
		wantSet[norm.String()] = struct{}{}
	}

	if d.state.UnderlayRouteMap == nil {
		d.state.UnderlayRouteMap = make(map[string]winOwnedRoute)
	}

	kept := make([]string, 0, len(d.state.UnderlayRoutes))
	present := make(map[string]struct{}, len(d.state.UnderlayRoutes))
	for _, oldCIDR := range d.state.UnderlayRoutes {
		if _, keep := wantSet[oldCIDR]; !keep {
			d.deleteUnderlayRouteLocked(oldCIDR, directLinks)
			delete(d.state.UnderlayRouteMap, oldCIDR)
		} else {
			kept = append(kept, oldCIDR)
			present[oldCIDR] = struct{}{}
		}
	}
	d.state.UnderlayRoutes = kept

	gwStr := origGW.String()
	record := func(cidr string) {
		if _, ok := present[cidr]; !ok {
			d.state.UnderlayRoutes = append(d.state.UnderlayRoutes, cidr)
			present[cidr] = struct{}{}
		}
		d.state.UnderlayRouteMap[cidr] = winOwnedRoute{LUID: origLUID, NextHop: gwStr}
	}

	for _, p := range desired {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 {
			continue
		}
		norm := p.Masked()
		if isPrefixCoveredByDirectLinks(directLinks, norm) {
			continue
		}
		cidr := norm.String()

		// If we previously installed this prefix via a different physical NIC or gateway,
		// remove the stale owned route first.
		if prev, hadPrev := d.state.UnderlayRouteMap[cidr]; hadPrev {
			if prev.LUID != origLUID || prev.NextHop != gwStr {
				d.deleteUnderlayRouteLocked(cidr, directLinks)
			}
		}

		if hasExactWindowsGatewayRoute(existing, origLUID, norm, origGW) {
			record(cidr)
			continue
		}
		if err := d.backend.AddIPv4Route(origLUID, norm, origGW, winRouteMetric); err != nil {
			return fmt.Errorf("add underlay route %s via %s (luid=%d): %w", cidr, gwStr, origLUID, err)
		}
		record(cidr)
	}
	return nil
}

func (d *windowsVpnOSDriver) deleteUnderlayRouteLocked(cidr string, directLinks []netip.Prefix) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 {
		return
	}
	norm := p.Masked()
	// Never delete a directly-connected on-link route.
	if isExactDirectLink(directLinks, norm) {
		return
	}
	var targetLUID uint64
	var targetGW netip.Addr
	if owned, ok := d.state.UnderlayRouteMap[cidr]; ok {
		targetLUID = owned.LUID
		if gw, parseErr := netip.ParseAddr(owned.NextHop); parseErr == nil && gw.Is4() && !gw.IsUnspecified() {
			targetGW = gw
		}
	}
	if targetLUID == 0 {
		targetLUID = d.state.OrigLUID
	}
	if !targetGW.IsValid() {
		if gw, parseErr := netip.ParseAddr(d.state.OrigGW); parseErr == nil && gw.Is4() && !gw.IsUnspecified() {
			targetGW = gw
		}
	}
	if targetLUID == 0 || !targetGW.IsValid() || targetGW.IsUnspecified() {
		return
	}
	_ = d.backend.DeleteIPv4Route(targetLUID, norm, targetGW)
}

func (d *windowsVpnOSDriver) reconcileTunnelRoutesLocked(req vpnOSApplyRequest, tunInfo winInterfaceInfo) error {
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0
	if needTun && (tunInfo.LUID == 0 || !tunInfo.Up) {
		return fmt.Errorf("tunnel interface %q is not up", req.TunDev)
	}

	// Preserve existing tunnel routes in-place while active on the same adapter
	// so physical underlay changes never flap 0.0.0.0/1 or split routes.
	sameTun := d.active && d.state.TunDev != "" && d.state.TunDev == req.TunDev &&
		d.state.TunLUID != 0 && d.state.TunLUID == tunInfo.LUID

	onLink := netip.IPv4Unspecified()
	oldTunLUID := d.state.TunLUID

	// Remove stale routes on the previous TUN adapter before updating TunDev/TunLUID.
	if req.DefaultViaTunnel {
		if !(d.state.DefaultRoutes && sameTun) && d.state.DefaultRoutes && oldTunLUID != 0 && oldTunLUID != tunInfo.LUID {
			d.deleteDefaultTunnelRoutesLocked()
		}
	} else if d.state.DefaultRoutes {
		d.deleteDefaultTunnelRoutesLocked()
	}

	desired := normalizeIPv4Prefixes(req.SplitTunnelCIDRs, netip.Addr{})
	wantSet := make(map[string]struct{}, len(desired))
	for _, p := range desired {
		if p.Bits() == 0 {
			continue
		}
		wantSet[p.String()] = struct{}{}
	}

	kept := make([]string, 0, len(d.state.TunnelRoutes))
	keptSet := make(map[string]struct{}, len(d.state.TunnelRoutes))
	for _, oldCIDR := range d.state.TunnelRoutes {
		if _, keep := wantSet[oldCIDR]; !keep || (!sameTun && oldTunLUID != 0 && oldTunLUID != tunInfo.LUID) {
			if oldTunLUID != 0 {
				if p, err := netip.ParsePrefix(oldCIDR); err == nil && p.IsValid() && p.Addr().Is4() && p.Bits() > 0 {
					_ = d.backend.DeleteIPv4Route(oldTunLUID, p.Masked(), onLink)
				}
			}
		} else {
			kept = append(kept, oldCIDR)
			keptSet[oldCIDR] = struct{}{}
		}
	}
	d.state.TunnelRoutes = kept

	// Record target TUN identity BEFORE adding any routes so partial failures
	// accurately clean up installed routes in restoreLocked() and persist state on keepFailClosed.
	if req.TunDev != "" {
		d.state.TunDev = req.TunDev
	}
	if tunInfo.LUID != 0 {
		d.state.TunLUID = tunInfo.LUID
	}

	if req.DefaultViaTunnel && !(d.state.DefaultRoutes && sameTun) {
		for _, halfStr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			half := netip.MustParsePrefix(halfStr)
			_ = d.backend.DeleteIPv4Route(tunInfo.LUID, half, onLink)
			if err := d.backend.AddIPv4Route(tunInfo.LUID, half, onLink, winRouteMetric); err != nil {
				return fmt.Errorf("add split-default route %s via %q: %w", halfStr, req.TunDev, err)
			}
			d.state.DefaultRoutes = true
		}
	}

	for _, p := range desired {
		if p.Bits() == 0 {
			continue
		}
		cidr := p.String()
		if sameTun {
			if _, exists := keptSet[cidr]; exists {
				continue
			}
		}
		_ = d.backend.DeleteIPv4Route(tunInfo.LUID, p, onLink)
		d.state.TunnelRoutes = winRemoveRouteEntry(d.state.TunnelRoutes, cidr)
		if err := d.backend.AddIPv4Route(tunInfo.LUID, p, onLink, winRouteMetric); err != nil {
			return fmt.Errorf("add split-tunnel route %s via %q: %w", cidr, req.TunDev, err)
		}
		d.state.TunnelRoutes = append(d.state.TunnelRoutes, cidr)
	}
	return nil
}

func (d *windowsVpnOSDriver) deleteDefaultTunnelRoutesLocked() {
	if d.state.TunLUID != 0 {
		onLink := netip.IPv4Unspecified()
		_ = d.backend.DeleteIPv4Route(d.state.TunLUID, netip.MustParsePrefix("0.0.0.0/1"), onLink)
		_ = d.backend.DeleteIPv4Route(d.state.TunLUID, netip.MustParsePrefix("128.0.0.0/1"), onLink)
	}
	d.state.DefaultRoutes = false
}

func (d *windowsVpnOSDriver) reconcileDNSLocked(req vpnOSApplyRequest, tunLUID uint64) error {
	ipv4Servers := filterIPv4DNS(req.DNSServers)
	if !req.ManageDNS || len(ipv4Servers) == 0 {
		if d.state.DNSModified || d.state.TunDNSModified {
			d.restoreDNSLocked()
		}
		return nil
	}

	origLUID := d.state.OrigLUID
	if origLUID == 0 {
		return errors.New("cannot manage DNS: Windows physical interface LUID is unavailable")
	}

	// Snapshot original IPv4 DNS on the physical interface once so restarts and
	// repeated Applies never overwrite the original DHCP/static configuration.
	if !d.state.DNSModified {
		cur, err := d.backend.GetIPv4DNS(origLUID)
		if err != nil {
			return fmt.Errorf("read current IPv4 DNS servers on %q: %w", d.state.OrigIface, err)
		}
		if cur.WasDHCP || len(cur.Servers) == 0 {
			d.state.SavedDNS = nil
			d.state.SavedDNSEmpty = true
		} else {
			saved := make([]string, 0, len(cur.Servers))
			for _, ip := range cur.Servers {
				if ip.IsValid() && ip.Is4() {
					saved = append(saved, ip.String())
				}
			}
			d.state.SavedDNS = saved
			d.state.SavedDNSEmpty = len(saved) == 0
		}
	}

	// Apply VPN DNS on physical interface so Windows SMHNR cannot leak queries to
	// the physical adapter's DHCP/LAN resolver.
	if err := d.backend.SetIPv4DNS(origLUID, ipv4Servers); err != nil {
		return fmt.Errorf("set IPv4 DNS servers on %q: %w", d.state.OrigIface, err)
	}
	d.state.DNSModified = true
	d.state.DNSLUID = origLUID

	// Also apply VPN DNS on the TUN adapter when routing default traffic through
	// the tunnel, and flush TUN DNS when switching back to split-only mode.
	if req.DefaultViaTunnel && tunLUID != 0 {
		if d.state.TunDNSModified && d.state.TunDNSLUID != 0 && d.state.TunDNSLUID != tunLUID {
			_ = d.backend.FlushIPv4DNS(d.state.TunDNSLUID)
		}
		if err := d.backend.SetIPv4DNS(tunLUID, ipv4Servers); err != nil {
			return fmt.Errorf("set IPv4 DNS servers on tunnel %q: %w", req.TunDev, err)
		}
		d.state.TunDNSModified = true
		d.state.TunDNSLUID = tunLUID
	} else if d.state.TunDNSModified {
		if d.state.TunDNSLUID != 0 {
			_ = d.backend.FlushIPv4DNS(d.state.TunDNSLUID)
		}
		d.state.TunDNSModified = false
		d.state.TunDNSLUID = 0
	}

	applied := make([]string, len(ipv4Servers))
	for i, ip := range ipv4Servers {
		applied[i] = ip.String()
	}
	d.state.AppliedDNS = applied

	if err := d.backend.FlushResolverCache(); err != nil {
		d.l.Warn("Failed to flush Windows DNS resolver cache", "error", err)
	}
	return nil
}

func (d *windowsVpnOSDriver) restorePhysicalDNSLocked() {
	luid := d.state.DNSLUID
	if luid == 0 {
		luid = d.state.OrigLUID
	}
	if luid != 0 && d.state.DNSModified {
		if d.state.SavedDNSEmpty || len(d.state.SavedDNS) == 0 {
			_ = d.backend.FlushIPv4DNS(luid)
		} else {
			addrs := parseIPv4Strings(d.state.SavedDNS)
			if len(addrs) == 0 {
				_ = d.backend.FlushIPv4DNS(luid)
			} else {
				_ = d.backend.SetIPv4DNS(luid, addrs)
			}
		}
	}
	d.state.DNSModified = false
	d.state.DNSLUID = 0
	d.state.SavedDNS = nil
	d.state.SavedDNSEmpty = false
}

func (d *windowsVpnOSDriver) restoreDNSLocked() {
	needFlush := d.state.DNSModified || d.state.TunDNSModified
	d.restorePhysicalDNSLocked()
	if d.state.TunDNSModified {
		luid := d.state.TunDNSLUID
		if luid == 0 {
			luid = d.state.TunLUID
		}
		if luid != 0 {
			_ = d.backend.FlushIPv4DNS(luid)
		}
		d.state.TunDNSModified = false
		d.state.TunDNSLUID = 0
	}
	d.state.AppliedDNS = nil
	if needFlush {
		if err := d.backend.FlushResolverCache(); err != nil {
			d.l.Warn("Failed to flush Windows DNS resolver cache on restore", "error", err)
		}
	}
}

func (d *windowsVpnOSDriver) Restore() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.restoreLocked()
}

func (d *windowsVpnOSDriver) restoreLocked() error {
	if !d.active && !winFileExists(d.statePath()) && !winFileExists(d.pfTokenPath()) &&
		!d.state.WFPActive && !d.state.DefaultRoutes && !d.state.DNSModified && !d.state.TunDNSModified &&
		len(d.state.UnderlayRoutes) == 0 && len(d.state.TunnelRoutes) == 0 {
		return nil
	}

	d.deleteDefaultTunnelRoutesLocked()
	if d.state.TunLUID != 0 {
		onLink := netip.IPv4Unspecified()
		for _, cidr := range d.state.TunnelRoutes {
			if p, err := netip.ParsePrefix(cidr); err == nil && p.IsValid() && p.Addr().Is4() && p.Bits() > 0 {
				_ = d.backend.DeleteIPv4Route(d.state.TunLUID, p.Masked(), onLink)
			}
		}
	}

	var directLinks []netip.Prefix
	if routes, err := d.backend.ListIPv4Routes(); err == nil {
		directLinks, _ = summarizeWindowsRoutes(routes, d.state.TunLUID)
	}
	for _, cidr := range d.state.UnderlayRoutes {
		d.deleteUnderlayRouteLocked(cidr, directLinks)
	}

	d.restoreDNSLocked()

	var wfpErr error
	if err := d.disableWFPLocked(); err != nil {
		wfpErr = err
		d.l.Warn("Failed to remove Windows WFP filters during restore", "error", err)
	}

	if wfpErr == nil {
		_ = os.Remove(d.statePath())
		d.active = false
		d.hasLastApplied = false
		d.lastAppliedReq = vpnOSApplyRequest{}
		d.lastAppliedPolicy = vpnOSRoutePolicy{}
		d.state = windowsPersistedState{}
		return nil
	}
	d.lastError = wfpErr.Error()
	return wfpErr
}

func (d *windowsVpnOSDriver) Status() vpnOSStatus {
	d.mu.Lock()
	st := vpnOSStatus{
		Supported:           true,
		KillswitchSupported: true,
		DNSSupported:        true,
		ActiveGW:            d.state.OrigGW,
		ActiveIface:         d.state.OrigIface,
		ActiveService:       d.state.OrigService,
		KillswitchActive:    d.state.KillswitchOn,
		IPv6Blocked:         d.state.IPv6Blocked,
		DNSActive:           d.state.DNSModified || d.state.TunDNSModified,
		AppliedDNS:          slices.Clone(d.state.AppliedDNS),
		LastError:           d.lastError,
	}
	active := d.active
	tunLUID := d.state.TunLUID
	tunDev := d.state.TunDev
	backend := d.backend
	d.mu.Unlock()

	if st.AppliedDNS == nil {
		st.AppliedDNS = []string{}
	}
	if !active && st.ActiveGW == "" && backend != nil {
		if gwInfo, err := backend.ProbePhysicalGateway(tunLUID, tunDev); err == nil && gwInfo.GW.IsValid() {
			st.ActiveGW = gwInfo.GW.String()
			st.ActiveIface = gwInfo.Alias
			if gwInfo.Desc != "" {
				st.ActiveService = gwInfo.Desc
			} else {
				st.ActiveService = gwInfo.Alias
			}
		}
	}
	return st
}

func (d *windowsVpnOSDriver) ProbePhysicalGateway() (string, string, bool) {
	d.mu.Lock()
	tunLUID := d.state.TunLUID
	tunDev := d.state.TunDev
	backend := d.backend
	d.mu.Unlock()

	if backend == nil {
		return "", "", false
	}
	gwInfo, err := backend.ProbePhysicalGateway(tunLUID, tunDev)
	if err != nil || !gwInfo.GW.IsValid() || !gwInfo.GW.Is4() || gwInfo.Alias == "" {
		return "", "", false
	}
	return gwInfo.GW.String(), gwInfo.Alias, true
}

func (d *windowsVpnOSDriver) CheckExternalIP(ctx context.Context) vpnExternalIPResult {
	return checkExternalIP(ctx, defaultExternalIPEndpoints)
}

func (d *windowsVpnOSDriver) ensureStateDir() error {
	if err := os.MkdirAll(d.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state_dir %q: %w", d.stateDir, err)
	}
	_ = os.Chmod(d.stateDir, 0o700)
	return nil
}

func (d *windowsVpnOSDriver) persistStateLocked() error {
	raw, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		return err
	}
	return winWriteFileAtomic(d.statePath(), raw, 0o600)
}

// buildWindowsWFPFilterSpec compiles the fail-closed Windows WFP filter set with
// strictly descending weights matching macOS PF precedence (vpn_panel_pf.go).
func buildWindowsWFPFilterSpec(req vpnOSApplyRequest, policy vpnOSRoutePolicy, origGW netip.Addr, tunLUID uint64) (winWFPFilterSpec, error) {
	if !isValidWindowsInterfaceAlias(req.TunDev) {
		return winWFPFilterSpec{}, fmt.Errorf("invalid Windows tunnel interface alias %q", req.TunDev)
	}
	if tunLUID == 0 {
		return winWFPFilterSpec{}, fmt.Errorf("invalid tunnel interface LUID 0 for %q", req.TunDev)
	}
	if !req.Killswitch && !req.BlockIPv6 {
		return winWFPFilterSpec{}, errors.New("WFP filter spec requested with neither killswitch nor IPv6 block enabled")
	}
	if policy.DefaultAction == "direct" && !req.BlockIPv6 {
		return winWFPFilterSpec{}, errors.New(`Windows WFP under default_action "direct" requires BlockIPv6=true`)
	}

	if err := rejectZeroPrefixes("bypass_nets", req.BypassCIDRs); err != nil {
		return winWFPFilterSpec{}, err
	}
	if err := rejectZeroPrefixes("split_direct", req.SplitDirectCIDRs); err != nil {
		return winWFPFilterSpec{}, err
	}
	if err := rejectZeroPrefixes("nebula_peers", req.UnderlayPeers); err != nil {
		return winWFPFilterSpec{}, err
	}
	if err := rejectZeroPrefixes("direct_nets", policy.DirectNets); err != nil {
		return winWFPFilterSpec{}, err
	}
	if err := rejectZeroPrefixes("via_static_nets", policy.ViaStaticNets); err != nil {
		return winWFPFilterSpec{}, err
	}
	if err := rejectZeroPrefixes("via_nets", policy.ViaNets); err != nil {
		return winWFPFilterSpec{}, err
	}
	if err := rejectZeroPrefixes("direct_dynamic", policy.DirectDynamicNets); err != nil {
		return winWFPFilterSpec{}, err
	}

	includeV6 := !req.BlockIPv6
	var bypassAll []netip.Prefix
	if policy.DirectMode == "userspace" {
		bypassAll = normalizePrefixes(req.BypassCIDRs, origGW, includeV6)
	} else {
		bypassAll = normalizePrefixes(mergePrefixes(req.BypassCIDRs, req.SplitDirectCIDRs, nil, includeV6), origGW, includeV6)
	}
	peers := normalizePrefixes(req.UnderlayPeers, netip.Addr{}, includeV6)
	viaStatic := normalizePrefixes(policy.ViaStaticNets, netip.Addr{}, includeV6)
	directDyn := normalizePrefixes(policy.DirectDynamicNets, netip.Addr{}, includeV6)
	directNets := normalizePrefixes(policy.DirectNets, netip.Addr{}, includeV6)
	viaNets := normalizePrefixes(policy.ViaNets, netip.Addr{}, includeV6)
	pendingSync := policy.PendingSync || policy.DirectSuppressed

	spec := winWFPFilterSpec{
		TunDev:        req.TunDev,
		TunLUID:       tunLUID,
		Killswitch:    req.Killswitch,
		BlockIPv6:     req.BlockIPv6,
		DefaultAction: policy.DefaultAction,
		PendingSync:   pendingSync,
	}

	// 1. Weight 15: Loopback permit (IPv4 & IPv6, outbound & inbound).
	spec.Rules = append(spec.Rules,
		winWFPRule{Name: "Permit loopback out v4", Layer: winWFPLayerConnectV4, Action: winWFPActionPermit, Weight: winWFPWeightLoopback, Kind: winWFPRuleLoopback},
		winWFPRule{Name: "Permit loopback in v4", Layer: winWFPLayerRecvAcceptV4, Action: winWFPActionPermit, Weight: winWFPWeightLoopback, Kind: winWFPRuleLoopback},
		winWFPRule{Name: "Permit loopback out v6", Layer: winWFPLayerConnectV6, Action: winWFPActionPermit, Weight: winWFPWeightLoopback, Kind: winWFPRuleLoopback},
		winWFPRule{Name: "Permit loopback in v6", Layer: winWFPLayerRecvAcceptV6, Action: winWFPActionPermit, Weight: winWFPWeightLoopback, Kind: winWFPRuleLoopback},
	)

	// 2. Weight 14: Block IPv6 (below loopback, above TUN permit so zero IPv6 leaks on any NIC).
	if req.BlockIPv6 {
		spec.Rules = append(spec.Rules,
			winWFPRule{Name: "Block all IPv6 out", Layer: winWFPLayerConnectV6, Action: winWFPActionBlock, Weight: winWFPWeightBlockIPv6, Kind: winWFPRuleBlockAll},
			winWFPRule{Name: "Block TUN IPv6 in", Layer: winWFPLayerRecvAcceptV6, Action: winWFPActionBlock, Weight: winWFPWeightBlockIPv6, Kind: winWFPRuleInterface, IfLUID: tunLUID},
		)
	}

	if !req.Killswitch {
		return spec, nil
	}

	// 3. Weight 13: Permit all traffic on the Nebula TUN interface.
	spec.Rules = append(spec.Rules,
		winWFPRule{Name: "Permit TUN out v4", Layer: winWFPLayerConnectV4, Action: winWFPActionPermit, Weight: winWFPWeightTunPermit, Kind: winWFPRuleInterface, IfLUID: tunLUID},
		winWFPRule{Name: "Permit TUN in v4", Layer: winWFPLayerRecvAcceptV4, Action: winWFPActionPermit, Weight: winWFPWeightTunPermit, Kind: winWFPRuleInterface, IfLUID: tunLUID},
	)
	if !req.BlockIPv6 {
		spec.Rules = append(spec.Rules,
			winWFPRule{Name: "Permit TUN out v6", Layer: winWFPLayerConnectV6, Action: winWFPActionPermit, Weight: winWFPWeightTunPermit, Kind: winWFPRuleInterface, IfLUID: tunLUID},
			winWFPRule{Name: "Permit TUN in v6", Layer: winWFPLayerRecvAcceptV6, Action: winWFPActionPermit, Weight: winWFPWeightTunPermit, Kind: winWFPRuleInterface, IfLUID: tunLUID},
		)
	}

	// 4. Weight 12: Permit DHCPv4 renewals so the physical underlay stays alive.
	spec.Rules = append(spec.Rules,
		winWFPRule{Name: "Permit DHCPv4 out", Layer: winWFPLayerConnectV4, Action: winWFPActionPermit, Weight: winWFPWeightDHCP, Kind: winWFPRuleDHCPv4},
		winWFPRule{Name: "Permit DHCPv4 in", Layer: winWFPLayerRecvAcceptV4, Action: winWFPActionPermit, Weight: winWFPWeightDHCP, Kind: winWFPRuleDHCPv4},
	)

	// 5. Weight 11: Permit bypass_nets (LAN, OrigGW/32, non-userspace split_direct), outbound + inbound.
	appendPrefixWFPRules(&spec.Rules, "Permit bypass_nets", bypassAll, winWFPActionPermit, winWFPWeightBypass, includeV6, true)

	// 6. Weight 10: Permit nebula_peers (MUST be above via_static_nets and via_nets), outbound + inbound.
	appendPrefixWFPRules(&spec.Rules, "Permit nebula_peers", peers, winWFPActionPermit, winWFPWeightNebulaPeers, includeV6, true)

	// 6b. Weight 9: Permit UDP/TCP port 53 to mesh_dns direct_upstreams over physical NIC (outbound only).
	appendDirectDNSWFPRules(&spec.Rules, req.DirectDNSUpstreams, winWFPWeightDirectDNS, includeV6)

	// 7. Weight 8: Block via_static_nets (outbound only; TUN already permitted at weight 13).
	appendPrefixWFPRules(&spec.Rules, "Block via_static_nets", viaStatic, winWFPActionBlock, winWFPWeightViaStatic, includeV6, false)

	// 8. Weight 7: Permit direct_dynamic (outbound only, NEVER inbound).
	appendPrefixWFPRules(&spec.Rules, "Permit direct_dynamic", directDyn, winWFPActionPermit, winWFPWeightDirectDynamic, includeV6, false)

	// 9. Weight 6: Permit direct_nets (outbound only, NEVER inbound).
	appendPrefixWFPRules(&spec.Rules, "Permit direct_nets", directNets, winWFPActionPermit, winWFPWeightDirectNets, includeV6, false)

	// 10. Weight 5: Block via_nets (outbound only).
	appendPrefixWFPRules(&spec.Rules, "Block via_nets", viaNets, winWFPActionBlock, winWFPWeightViaNets, includeV6, false)

	// 11. Weight 1: Fail-closed catch-all outbound block.
	if policy.DefaultAction != "direct" || pendingSync {
		spec.Rules = append(spec.Rules,
			winWFPRule{Name: "Block all outbound v4", Layer: winWFPLayerConnectV4, Action: winWFPActionBlock, Weight: winWFPWeightCatchAll, Kind: winWFPRuleBlockAll},
		)
		if !req.BlockIPv6 {
			spec.Rules = append(spec.Rules,
				winWFPRule{Name: "Block all outbound v6", Layer: winWFPLayerConnectV6, Action: winWFPActionBlock, Weight: winWFPWeightCatchAll, Kind: winWFPRuleBlockAll},
			)
		}
	}

	return spec, nil
}

func appendPrefixWFPRules(dst *[]winWFPRule, label string, prefixes []netip.Prefix, action winWFPAction, weight uint8, includeV6, includeInbound bool) {
	if len(prefixes) == 0 {
		return
	}
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		if !p.IsValid() || p.Bits() == 0 {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p.Masked())
		} else if includeV6 && p.Addr().Is6() {
			v6 = append(v6, p.Masked())
		}
	}
	addChunks := func(family string, layerOut, layerIn winWFPLayer, list []netip.Prefix) {
		for start := 0; start < len(list); start += winMaxWFPChunkSize {
			end := min(start+winMaxWFPChunkSize, len(list))
			chunk := slices.Clone(list[start:end])
			suffix := ""
			if len(list) > winMaxWFPChunkSize {
				suffix = fmt.Sprintf(" #%d", start/winMaxWFPChunkSize+1)
			}
			*dst = append(*dst, winWFPRule{
				Name:     fmt.Sprintf("%s out %s%s", label, family, suffix),
				Layer:    layerOut,
				Action:   action,
				Weight:   weight,
				Kind:     winWFPRuleRemotePrefixes,
				Prefixes: chunk,
			})
			if includeInbound {
				*dst = append(*dst, winWFPRule{
					Name:     fmt.Sprintf("%s in %s%s", label, family, suffix),
					Layer:    layerIn,
					Action:   action,
					Weight:   weight,
					Kind:     winWFPRuleRemotePrefixes,
					Prefixes: chunk,
				})
			}
		}
	}
	if len(v4) > 0 {
		addChunks("v4", winWFPLayerConnectV4, winWFPLayerRecvAcceptV4, v4)
	}
	if len(v6) > 0 {
		addChunks("v6", winWFPLayerConnectV6, winWFPLayerRecvAcceptV6, v6)
	}
}

func appendDirectDNSWFPRules(dst *[]winWFPRule, upstreams []netip.Addr, weight uint8, includeV6 bool) {
	v4Addrs, v6Addrs := normalizePFDirectDNSUpstreams(upstreams, includeV6)
	addFamily := func(family string, layer winWFPLayer, addrs []netip.Addr) {
		if len(addrs) == 0 {
			return
		}
		pfxs := make([]netip.Prefix, len(addrs))
		for i, ip := range addrs {
			pfxs[i] = netip.PrefixFrom(ip, ip.BitLen())
		}
		for start := 0; start < len(pfxs); start += winMaxWFPChunkSize {
			end := min(start+winMaxWFPChunkSize, len(pfxs))
			chunk := slices.Clone(pfxs[start:end])
			suffix := ""
			if len(pfxs) > winMaxWFPChunkSize {
				suffix = fmt.Sprintf(" #%d", start/winMaxWFPChunkSize+1)
			}
			*dst = append(*dst,
				winWFPRule{
					Name:       fmt.Sprintf("Permit direct_dns udp out %s%s", family, suffix),
					Layer:      layer,
					Action:     winWFPActionPermit,
					Weight:     weight,
					Kind:       winWFPRuleDirectDNS,
					Protocol:   17,
					RemotePort: 53,
					Prefixes:   chunk,
				},
				winWFPRule{
					Name:       fmt.Sprintf("Permit direct_dns tcp out %s%s", family, suffix),
					Layer:      layer,
					Action:     winWFPActionPermit,
					Weight:     weight,
					Kind:       winWFPRuleDirectDNS,
					Protocol:   6,
					RemotePort: 53,
					Prefixes:   chunk,
				},
			)
		}
	}
	addFamily("v4", winWFPLayerConnectV4, v4Addrs)
	if includeV6 {
		addFamily("v6", winWFPLayerConnectV6, v6Addrs)
	}
}

// encodeWinWFPv4AddrMask converts an IPv4 prefix into the host-byte-order
// (addr, mask) pair expected by Windows WFP FWP_V4_ADDR_AND_MASK.
func encodeWinWFPv4AddrMask(p netip.Prefix) (addr, mask uint32, ok bool) {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() <= 0 || p.Bits() > 32 {
		return 0, 0, false
	}
	norm := p.Masked()
	b := norm.Addr().As4()
	addr = binary.BigEndian.Uint32(b[:])
	mask = ^uint32(0) << uint(32-norm.Bits())
	return addr, mask, true
}

// selectWindowsPhysicalGateway chooses the lowest-metric UP non-TUN, non-loopback
// IPv4 default gateway matching direct_fwd_dialer_windows.go's selection criteria.
func selectWindowsPhysicalGateway(
	routes []winIPv4Route,
	ipifMetrics map[uint64]uint32,
	ifs []winInterfaceInfo,
	excludeLUID uint64,
	excludeAlias string,
) (winPhysicalGateway, bool) {
	upByLUID := make(map[uint64]winInterfaceInfo, len(ifs))
	for _, info := range ifs {
		if !info.Up || info.LUID == 0 {
			continue
		}
		if excludeLUID != 0 && info.LUID == excludeLUID {
			continue
		}
		if excludeAlias != "" && strings.EqualFold(info.Alias, excludeAlias) {
			continue
		}
		upByLUID[info.LUID] = info
	}

	var best winPhysicalGateway
	var bestMetric uint64
	found := false

	for _, r := range routes {
		if r.Loopback || r.OnLink || r.Destination.Bits() != 0 {
			continue
		}
		if !r.NextHop.IsValid() || !r.NextHop.Is4() || r.NextHop.IsUnspecified() || r.NextHop.IsLoopback() {
			continue
		}
		if excludeLUID != 0 && r.LUID == excludeLUID {
			continue
		}
		ifInfo, isUp := upByLUID[r.LUID]
		if !isUp {
			continue
		}
		combined := uint64(r.Metric) + uint64(ipifMetrics[r.LUID])
		if !found || combined < bestMetric || (combined == bestMetric && (ifInfo.IfIndex < best.IfIndex || (ifInfo.IfIndex == best.IfIndex && ifInfo.LUID < best.LUID))) {
			bestMetric = combined
			best = winPhysicalGateway{
				GW:      r.NextHop.Unmap(),
				LUID:    ifInfo.LUID,
				IfIndex: ifInfo.IfIndex,
				Alias:   ifInfo.Alias,
				Desc:    ifInfo.Desc,
			}
			found = true
		}
	}
	return best, found
}

// summarizeWindowsRoutes extracts directly-connected on-link IPv4 subnets (excluding
// TUN and loopback) plus a lookup slice of existing gateway routes.
func summarizeWindowsRoutes(routes []winIPv4Route, tunLUID uint64) (directLinks []netip.Prefix, gwRoutes []winIPv4Route) {
	seenLinks := make(map[netip.Prefix]struct{})
	for _, r := range routes {
		if r.Loopback || !r.Destination.IsValid() || !r.Destination.Addr().Is4() || r.Destination.Bits() == 0 {
			continue
		}
		norm := r.Destination.Masked()
		if r.OnLink || !r.NextHop.IsValid() || r.NextHop.IsUnspecified() {
			if tunLUID != 0 && r.LUID == tunLUID {
				continue
			}
			if _, dup := seenLinks[norm]; !dup {
				seenLinks[norm] = struct{}{}
				directLinks = append(directLinks, norm)
			}
			continue
		}
		r.Destination = norm
		r.NextHop = r.NextHop.Unmap()
		gwRoutes = append(gwRoutes, r)
	}
	slices.SortFunc(directLinks, comparePrefixes)
	return directLinks, gwRoutes
}

func hasExactWindowsGatewayRoute(routes []winIPv4Route, luid uint64, dst netip.Prefix, gw netip.Addr) bool {
	norm := dst.Masked()
	gw = gw.Unmap()
	for _, r := range routes {
		if r.LUID == luid && !r.OnLink && r.Destination == norm && r.NextHop == gw {
			return true
		}
	}
	return false
}

// isValidWindowsInterfaceAlias validates Windows adapter alias names (allowing spaces,
// hyphens, dots, parentheses, underscores, and Unicode while rejecting empty strings,
// control characters/NUL, and names exceeding IF_MAX_STRING_SIZE).
func isValidWindowsInterfaceAlias(name string) bool {
	if name == "" || strings.TrimSpace(name) == "" || len(name) > winMaxAliasLen {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validateWindowsApplyTunDev(req vpnOSApplyRequest) error {
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0 || req.Killswitch || req.BlockIPv6
	if needTun && !isValidWindowsInterfaceAlias(req.TunDev) {
		return fmt.Errorf("invalid Windows tunnel device name %q", req.TunDev)
	}
	return nil
}

func filterIPv4DNS(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, ip := range addrs {
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		u := ip.Unmap()
		if !u.Is4() || u.IsUnspecified() {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

func parseIPv4Strings(raw []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && ip.IsValid() && ip.Unmap().Is4() {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

func parseWindowsRegistryDNSList(raw string) []netip.Addr {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	})
	return parseIPv4Strings(fields)
}

func readWinPFToken(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func winFileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func winWriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func winRemoveRouteEntry(routes []string, target string) []string {
	return slices.DeleteFunc(routes, func(s string) bool { return s == target })
}
