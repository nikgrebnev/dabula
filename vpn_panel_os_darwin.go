//go:build darwin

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
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/gaissmai/bart"
)

const (
	darwinPFConfName          = "pf.conf"
	darwinPFTokenName         = "pf.token"
	darwinStateName           = "os_state.json"
	darwinPFDirectNetsName    = "pf_direct_nets.table"
	darwinPFViaStaticNetsName = "pf_via_static_nets.table"
	darwinPFViaNetsName       = "pf_via_nets.table"
)

type darwinPersistedState struct {
	OrigGW           string            `json:"origGW,omitempty"`
	OrigIface        string            `json:"origIface,omitempty"`
	OrigService      string            `json:"origService,omitempty"`
	SavedDNS         []string          `json:"savedDNS,omitempty"`
	SavedDNSEmpty    bool              `json:"savedDNSEmpty,omitempty"`
	DNSModified      bool              `json:"dnsModified,omitempty"`
	AppliedDNS       []string          `json:"appliedDNS,omitempty"`
	UnderlayRoutes       []string          `json:"underlayRoutes,omitempty"`
	UnderlayRouteGWs     map[string]string `json:"underlayRouteGWs,omitempty"`
	UnderlayIfscopeIface string            `json:"underlayIfscopeIface,omitempty"`
	UnderlayIfscopeGW    string            `json:"underlayIfscopeGW,omitempty"`
	TunnelRoutes         []string          `json:"tunnelRoutes,omitempty"`
	DefaultRoutes    bool              `json:"defaultRoutes,omitempty"`
	TunDev           string            `json:"tunDev,omitempty"`
	PFActive         bool              `json:"pfActive,omitempty"`
	KillswitchOn     bool              `json:"killswitchOn,omitempty"`
	IPv6Blocked      bool              `json:"ipv6Blocked,omitempty"`
}

func (s darwinPersistedState) clone() darwinPersistedState {
	s.SavedDNS = slices.Clone(s.SavedDNS)
	s.AppliedDNS = slices.Clone(s.AppliedDNS)
	s.UnderlayRoutes = slices.Clone(s.UnderlayRoutes)
	s.UnderlayRouteGWs = maps.Clone(s.UnderlayRouteGWs)
	s.TunnelRoutes = slices.Clone(s.TunnelRoutes)
	return s
}

// backfillUnderlayRouteGWs populates per-route gateway tracking for legacy
// os_state.json files that only stored UnderlayRoutes and OrigGW, so upgrades
// still issue gateway-scoped route deletes instead of bare deletes.
func backfillUnderlayRouteGWs(s *darwinPersistedState) {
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

type darwinVpnOSDriver struct {
	l        *slog.Logger
	stateDir string
	runCmd   func(name string, args ...string) (string, error)
	isRoot   func() bool

	mu                sync.Mutex
	active            bool
	hasLastApplied    bool
	lastAppliedReq    vpnOSApplyRequest
	lastAppliedPolicy vpnOSRoutePolicy
	state             darwinPersistedState
	lastError         string

	hasLastPFPolicy      bool
	hasLastDirectDynamic bool
	lastDirectDynamic    []netip.Prefix
	lastDefaultAction    string
	lastPendingSync      bool
	lastDirectAllowed    *bart.Lite
	lastViaBlocked       *bart.Lite
}

func newVpnOSDriver(l *slog.Logger, stateDir string) vpnOSDriver {
	if l == nil {
		l = slog.Default()
	}
	if stateDir == "" {
		stateDir = defaultVpnPanelStateDir()
	}
	return &darwinVpnOSDriver{
		l:        l,
		stateDir: stateDir,
		runCmd:   execDarwinCmd,
		isRoot:   func() bool { return os.Geteuid() == 0 },
	}
}

func execDarwinCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func (d *darwinVpnOSDriver) Capabilities() vpnOSCapabilities {
	return vpnOSCapabilities{
		Supported:           true,
		KillswitchSupported: true,
		DNSSupported:        true,
		RouteSupported:      true,
	}
}

func (d *darwinVpnOSDriver) pfConfPath() string  { return filepath.Join(d.stateDir, darwinPFConfName) }
func (d *darwinVpnOSDriver) pfTokenPath() string { return filepath.Join(d.stateDir, darwinPFTokenName) }
func (d *darwinVpnOSDriver) statePath() string   { return filepath.Join(d.stateDir, darwinStateName) }
func (d *darwinVpnOSDriver) pfDirectNetsPath() string {
	return filepath.Join(d.stateDir, darwinPFDirectNetsName)
}
func (d *darwinVpnOSDriver) pfViaStaticNetsPath() string {
	return filepath.Join(d.stateDir, darwinPFViaStaticNetsName)
}
func (d *darwinVpnOSDriver) pfViaNetsPath() string {
	return filepath.Join(d.stateDir, darwinPFViaNetsName)
}

// Recover inspects stateDir for leftover artifacts from an unclean shutdown and
// cleanly releases any saved PF token, routes, and DNS changes.
func (d *darwinVpnOSDriver) Recover() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	hasState := fileExists(d.statePath())
	hasToken := fileExists(d.pfTokenPath())
	if !hasState && !hasToken {
		return nil
	}
	if !d.isRoot() {
		return errors.New("macOS vpn_panel recovery requires root privileges (run via sudo)")
	}
	d.l.Warn("Recovering leftover macOS vpn_panel OS state from previous run", "stateDir", d.stateDir)

	var saved darwinPersistedState
	if hasState {
		if raw, err := os.ReadFile(d.statePath()); err == nil {
			_ = json.Unmarshal(raw, &saved)
			backfillUnderlayRouteGWs(&saved)
		}
	}
	d.state = saved
	d.active = true
	return d.restoreLocked()
}

func (d *darwinVpnOSDriver) Apply(req vpnOSApplyRequest) error {
	return d.ApplyWithPolicy(req, vpnOSRoutePolicy{})
}

func (d *darwinVpnOSDriver) ApplyWithPolicy(req vpnOSApplyRequest, policy vpnOSRoutePolicy) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	// On macOS under default_action: direct, OS routes are IPv4-only, so always
	// enforce IPv6 blocking via PF to prevent en0 IPv6 bypass.
	if policy.DefaultAction == "direct" {
		req.BlockIPv6 = true
	}

	if req.isEmpty() {
		return d.restoreLocked()
	}
	if !d.isRoot() {
		err := errors.New("macOS routing, PF killswitch, and DNS changes require root privileges (run Nebula via sudo or LaunchDaemon)")
		d.lastError = err.Error()
		return err
	}
	if err := validateApplyTunDev(req); err != nil {
		d.lastError = err.Error()
		return err
	}

	wasActive := d.active
	hadToken := readDarwinPFToken(d.pfTokenPath()) != ""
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

	if err := d.applySequenceLocked(req, policy); err != nil {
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
// saved DNS servers, active routes, and PF killswitch state are preserved on restart.
func (d *darwinVpnOSDriver) adoptPersistedStateLocked() {
	raw, err := os.ReadFile(d.statePath())
	if err != nil {
		return
	}
	var saved darwinPersistedState
	if err := json.Unmarshal(raw, &saved); err == nil {
		backfillUnderlayRouteGWs(&saved)
		d.state = saved
	}
}

func validateApplyTunDev(req vpnOSApplyRequest) error {
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0 || req.Killswitch || req.BlockIPv6
	if needTun && !isSafeInterfaceName(req.TunDev) {
		return fmt.Errorf("invalid tunnel device name %q", req.TunDev)
	}
	return nil
}

// rollbackToLastAppliedLocked restores the last known-good request after a
// mid-sequence failure while active, preventing host kernel and UI split-brain.
// When keepFailClosed is true it never tears down PF or tunnel default routes.
func (d *darwinVpnOSDriver) rollbackToLastAppliedLocked(prevState darwinPersistedState, keepFailClosed bool) {
	if d.hasLastApplied && !d.lastAppliedReq.isEmpty() {
		if err := d.applySequenceLocked(d.lastAppliedReq, d.lastAppliedPolicy); err == nil {
			_ = d.persistStateLocked()
			return
		} else if keepFailClosed {
			d.l.Warn("Failed to re-apply previous macOS vpn_panel state; staying fail-closed", "error", err)
		} else {
			d.l.Warn("Failed to re-apply previous macOS vpn_panel state; restoring host defaults", "error", err)
		}
	}
	if keepFailClosed {
		d.restoreFailClosedStateLocked(prevState)
		return
	}
	_ = d.restoreLocked()
}

// restoreFailClosedStateLocked rolls back in-memory metadata to prevState while
// preserving live kernel route, PF, and DNS tracking so fail-closed state stays
// intact and accurately reflected in os_state.json.
func (d *darwinVpnOSDriver) restoreFailClosedStateLocked(prevState darwinPersistedState) {
	cur := d.state
	d.state = prevState
	d.state.UnderlayRoutes = cur.UnderlayRoutes
	d.state.UnderlayRouteGWs = cur.UnderlayRouteGWs
	d.state.UnderlayIfscopeIface = cur.UnderlayIfscopeIface
	d.state.UnderlayIfscopeGW = cur.UnderlayIfscopeGW
	d.state.TunnelRoutes = cur.TunnelRoutes
	d.state.DefaultRoutes = cur.DefaultRoutes
	d.state.TunDev = cur.TunDev
	d.state.PFActive = cur.PFActive
	d.state.KillswitchOn = cur.KillswitchOn
	d.state.IPv6Blocked = cur.IPv6Blocked
	d.state.DNSModified = cur.DNSModified
	d.state.SavedDNS = cur.SavedDNS
	d.state.SavedDNSEmpty = cur.SavedDNSEmpty
	d.state.AppliedDNS = cur.AppliedDNS
	if d.state.PFActive || len(d.state.UnderlayRoutes) > 0 || len(d.state.TunnelRoutes) > 0 || d.state.DefaultRoutes || d.state.DNSModified || d.state.UnderlayIfscopeIface != "" {
		_ = d.persistStateLocked()
	}
}

func (d *darwinVpnOSDriver) applySequenceLocked(req vpnOSApplyRequest, policy vpnOSRoutePolicy) error {
	if err := validateApplyTunDev(req); err != nil {
		return err
	}
	origGW, err := netip.ParseAddr(d.state.OrigGW)
	if err != nil {
		return fmt.Errorf("invalid saved physical gateway %q: %w", d.state.OrigGW, err)
	}

	// 1. Activate or update PF killswitch FIRST (fail-closed zero-leak order).
	if err := d.applyPFLocked(req, policy, origGW); err != nil {
		return err
	}

	// 2. Install underlay routes (bypass + Nebula peers; split-direct only when not using userspace direct_mode).
	var underlayDirect []netip.Prefix
	if policy.DirectMode != "userspace" {
		underlayDirect = req.SplitDirectCIDRs
	}
	underlayTargets := mergePrefixes(req.BypassCIDRs, req.UnderlayPeers, underlayDirect, false)
	if err := d.reconcileUnderlayRoutesLocked(underlayTargets, origGW); err != nil {
		return err
	}

	// Ensure the physical underlay interface has an IFSCOPE default route when
	// direct_mode=userspace (IP_BOUND_IF) is paired with tunnel default routes,
	// because single-NIC macOS hosts often lack an IFSCOPE default entry.
	needIfscope := policy.DirectMode == "userspace" && req.DefaultViaTunnel && d.state.OrigIface != "" && origGW.IsValid()
	if err := d.reconcileUnderlayIfscopeRouteLocked(d.state.OrigIface, origGW.String(), needIfscope); err != nil {
		return err
	}

	// Persist state before touching split-default routes or DNS so crashes recover cleanly.
	if err := d.persistStateLocked(); err != nil {
		return err
	}

	// 3. Reconcile split-default and split-tunnel routes via TUN interface.
	if err := d.reconcileTunnelRoutesLocked(req); err != nil {
		return err
	}

	// 4. Reconcile system DNS servers.
	if err := d.reconcileDNSLocked(req); err != nil {
		return err
	}
	return nil
}

func (d *darwinVpnOSDriver) refreshUnderlayLocked(tunDev string) error {
	gw, iface, err := detectDarwinPhysicalGateway(d.runCmd, tunDev)
	if err != nil {
		return err
	}
	svc := d.state.OrigService
	if iface != d.state.OrigIface {
		if d.state.DNSModified && d.state.OrigService != "" {
			// Restore DNS on the previous network service before switching interfaces so a
			// failed networksetup lookup for the new interface never orphans old DNS.
			d.restoreDNSLocked()
		} else {
			d.state.SavedDNS = nil
			d.state.SavedDNSEmpty = false
		}
		svc = ""
		if svcOut, err := d.runCmd("networksetup", "-listnetworkserviceorder"); err == nil {
			svc = parseDarwinServiceForIface(svcOut, iface)
		}
	} else if svc == "" {
		if svcOut, err := d.runCmd("networksetup", "-listnetworkserviceorder"); err == nil {
			svc = parseDarwinServiceForIface(svcOut, iface)
		}
	}
	d.state.OrigGW = gw.String()
	d.state.OrigIface = iface
	d.state.OrigService = svc
	return nil
}

func (d *darwinVpnOSDriver) applyPFLocked(req vpnOSApplyRequest, policy vpnOSRoutePolicy, origGW netip.Addr) error {
	if policy.DefaultAction == "direct" {
		req.BlockIPv6 = true
	}
	if !req.Killswitch && !req.BlockIPv6 {
		if d.state.PFActive || fileExists(d.pfTokenPath()) {
			d.disablePFLocked()
		}
		return nil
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

	pfCfg := vpnPFConfig{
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
		DirectDynamicCount: len(directDynamic),
		DirectDNSUpstreams: slices.Clone(req.DirectDNSUpstreams),
	}

	if req.Killswitch {
		if err := writeDarwinPFTableFile(d.pfDirectNetsPath(), directNets); err != nil {
			return fmt.Errorf("write PF direct_nets table: %w", err)
		}
		if err := writeDarwinPFTableFile(d.pfViaStaticNetsPath(), viaStaticNets); err != nil {
			return fmt.Errorf("write PF via_static_nets table: %w", err)
		}
		if err := writeDarwinPFTableFile(d.pfViaNetsPath(), viaNets); err != nil {
			return fmt.Errorf("write PF via_nets table: %w", err)
		}
		pfCfg.DirectNetsFile = d.pfDirectNetsPath()
		pfCfg.ViaStaticNetsFile = d.pfViaStaticNetsPath()
		pfCfg.ViaNetsFile = d.pfViaNetsPath()
	}

	conf, err := generateDarwinPFConf(pfCfg)
	if err != nil {
		return fmt.Errorf("generate PF rules: %w", err)
	}
	if err := writeFileAtomic(d.pfConfPath(), []byte(conf), 0o600); err != nil {
		return fmt.Errorf("write PF config: %w", err)
	}
	if out, err := d.runCmd("pfctl", "-n", "-f", d.pfConfPath()); err != nil {
		return fmt.Errorf("validate PF config: %w (%s)", err, strings.TrimSpace(out))
	}

	hasToken := readDarwinPFToken(d.pfTokenPath()) != ""
	alreadyEnabled := hasToken && d.isPFEnabledLocked()
	wasKillswitchActive := d.state.KillswitchOn || (!d.active && alreadyEnabled)

	if alreadyEnabled {
		// Atomic in-place rule swap preserving the existing PF reference token
		// (zero-gap fail-closed across Always-On restarts and network changes).
		if out, err := d.runCmd("pfctl", "-f", d.pfConfPath()); err != nil {
			return fmt.Errorf("reload PF rules: %w (%s)", err, strings.TrimSpace(out))
		}
	} else {
		out, err := d.runCmd("pfctl", "-E", "-f", d.pfConfPath())
		if err != nil {
			return fmt.Errorf("enable PF killswitch: %w (%s)", err, strings.TrimSpace(out))
		}
		token := parseDarwinPFToken(out)
		if token == "" {
			_, _ = d.runCmd("pfctl", "-f", "/etc/pf.conf")
			return fmt.Errorf("enable PF killswitch: pfctl -E did not return a reference token (%s)", strings.TrimSpace(out))
		}
		if err := os.WriteFile(d.pfTokenPath(), []byte(token+"\n"), 0o600); err != nil {
			_, _ = d.runCmd("pfctl", "-f", "/etc/pf.conf")
			_, _ = d.runCmd("pfctl", "-X", token)
			return fmt.Errorf("write PF token: %w", err)
		}
	}

	d.state.PFActive = true
	d.state.KillswitchOn = req.Killswitch
	d.state.IPv6Blocked = req.BlockIPv6

	// Reconcile memory-only <direct_dynamic> table via pfctl -T replace / -T flush so
	// pfctl -f reloads never wipe live dynamic entries while stale entries are pruned.
	if req.Killswitch {
		if len(directDynamic) > 0 {
			args := make([]string, 0, 4+len(directDynamic))
			args = append(args, "-t", "direct_dynamic", "-T", "replace")
			for _, p := range directDynamic {
				args = append(args, p.String())
			}
			if out, err := d.runCmd("pfctl", args...); err != nil {
				return fmt.Errorf("sync PF direct_dynamic table: %w (%s)", err, strings.TrimSpace(out))
			}
			d.hasLastDirectDynamic = true
			d.lastDirectDynamic = slices.Clone(directDynamic)
		} else if !d.hasLastApplied || d.hasLastDirectDynamic {
			if out, err := d.runCmd("pfctl", "-t", "direct_dynamic", "-T", "flush"); err != nil {
				return fmt.Errorf("flush PF direct_dynamic table: %w (%s)", err, strings.TrimSpace(out))
			}
			d.hasLastDirectDynamic = false
			d.lastDirectDynamic = nil
		}
	}

	newDirectAllowed := prefixesToBartLite(directNets, directDynamic)
	newViaBlocked := prefixesToBartLite(viaStaticNets, viaNets)

	// Flush states on initial killswitch activation; on in-place reloads only
	// kill targeted states for prefixes that moved from direct -> via.
	if req.Killswitch && (!alreadyEnabled || !wasKillswitchActive) {
		_, _ = d.runCmd("pfctl", "-F", "states")
	} else if req.Killswitch && alreadyEnabled && wasKillswitchActive && d.hasLastPFPolicy {
		if d.lastDefaultAction == "direct" && !d.lastPendingSync && (policy.DefaultAction != "direct" || pendingSync) {
			_, _ = d.runCmd("pfctl", "-F", "states")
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
				_ = d.killPFStatesForPrefixes(context.Background(), moved.AggregatePersist())
			}
		}
	}

	d.hasLastPFPolicy = req.Killswitch
	d.lastDefaultAction = policy.DefaultAction
	d.lastPendingSync = pendingSync
	d.lastDirectAllowed = newDirectAllowed
	d.lastViaBlocked = newViaBlocked

	return nil
}

func (d *darwinVpnOSDriver) SyncDirectDynamic(prefixes []netip.Prefix) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.active || !d.state.KillswitchOn {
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
	if len(norm) > 0 {
		args := make([]string, 0, 4+len(norm))
		args = append(args, "-t", "direct_dynamic", "-T", "replace")
		for _, p := range norm {
			args = append(args, p.String())
		}
		if out, err := d.runCmd("pfctl", args...); err != nil {
			return fmt.Errorf("sync PF direct_dynamic table: %w (%s)", err, strings.TrimSpace(out))
		}
		d.hasLastDirectDynamic = true
		d.lastDirectDynamic = norm
	} else if d.hasLastDirectDynamic {
		if out, err := d.runCmd("pfctl", "-t", "direct_dynamic", "-T", "flush"); err != nil {
			return fmt.Errorf("clear PF direct_dynamic table: %w (%s)", err, strings.TrimSpace(out))
		}
		d.hasLastDirectDynamic = false
		d.lastDirectDynamic = nil
	}
	if d.hasLastPFPolicy {
		var directNets []netip.Prefix
		if d.hasLastApplied {
			directNets = normalizePrefixes(d.lastAppliedPolicy.DirectNets, netip.Addr{}, includeV6)
		}
		prev := d.lastDirectAllowed
		next := prefixesToBartLite(directNets, norm)
		d.lastDirectAllowed = next
		if prev != nil && prev.Size() > 0 {
			var removed *bart.Lite
			if next != nil && next.Size() > 0 {
				removed = prev.DifferencePersist(next)
			} else {
				removed = prev
			}
			if removed != nil && removed.Size() > 0 {
				_ = d.killPFStatesForPrefixes(context.Background(), removed.AggregatePersist())
			}
		}
	}
	return nil
}

func (d *darwinVpnOSDriver) killPFStatesForPrefixes(ctx context.Context, moved *bart.Lite) error {
	return killPFStatesForPrefixes(ctx, moved, func(_ context.Context, name string, args ...string) (string, error) {
		return d.runCmd(name, args...)
	})
}

func writeDarwinPFTableFile(path string, prefixes []netip.Prefix) error {
	var b strings.Builder
	for _, p := range prefixes {
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
	return writeFileAtomic(path, []byte(b.String()), 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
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

func (d *darwinVpnOSDriver) isPFEnabledLocked() bool {
	out, err := d.runCmd("pfctl", "-s", "info")
	if err != nil {
		return false
	}
	return strings.Contains(out, "Status: Enabled")
}

func readDarwinPFToken(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (d *darwinVpnOSDriver) disablePFLocked() {
	_, _ = d.runCmd("pfctl", "-f", "/etc/pf.conf")
	_, _ = d.runCmd("pfctl", "-t", "direct_dynamic", "-T", "kill")
	if raw, err := os.ReadFile(d.pfTokenPath()); err == nil {
		if token := strings.TrimSpace(string(raw)); token != "" {
			_, _ = d.runCmd("pfctl", "-X", token)
		}
	}
	_ = os.Remove(d.pfTokenPath())
	_ = os.Remove(d.pfConfPath())
	_ = os.Remove(d.pfDirectNetsPath())
	_ = os.Remove(d.pfViaStaticNetsPath())
	_ = os.Remove(d.pfViaNetsPath())
	d.hasLastPFPolicy = false
	d.hasLastDirectDynamic = false
	d.lastDirectDynamic = nil
	d.lastDefaultAction = ""
	d.lastPendingSync = false
	d.lastDirectAllowed = nil
	d.lastViaBlocked = nil
	d.state.PFActive = false
	d.state.KillswitchOn = false
	d.state.IPv6Blocked = false
}

func (d *darwinVpnOSDriver) reconcileUnderlayRoutesLocked(desired []netip.Prefix, gw netip.Addr) error {
	snapshot := d.queryDarwinRoutes()
	wantSet := make(map[string]struct{}, len(desired))
	for _, p := range desired {
		if isPrefixCoveredByDirectLinks(snapshot.directLinks, p) {
			continue
		}
		wantSet[p.String()] = struct{}{}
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
		if isPrefixCoveredByDirectLinks(snapshot.directLinks, p) {
			continue
		}
		norm := p.Masked()
		cidr := norm.String()
		if curGW, inTable := snapshot.prefixGWs[norm]; inTable {
			if curGW == gwStr {
				record(cidr)
				continue
			}
			if strings.HasPrefix(curGW, "link#") {
				continue
			}
			if curAddr, err := netip.ParseAddr(curGW); err == nil && curAddr.Is4() {
				chOut, chErr := d.runCmd("route", "-n", "change", "-net", cidr, gwStr)
				if chErr == nil {
					record(cidr)
					continue
				}
				if !strings.Contains(chOut, "not in table") {
					return fmt.Errorf("change underlay route %s via %s: %w (%s)", cidr, gwStr, chErr, strings.TrimSpace(chOut))
				}
			}
		}

		if out, err := d.runCmd("route", "-n", "add", "-net", cidr, gwStr); err != nil {
			if strings.Contains(out, "File exists") {
				if chOut, chErr := d.runCmd("route", "-n", "change", "-net", cidr, gwStr); chErr != nil {
					return fmt.Errorf("change underlay route %s via %s: %w (%s)", cidr, gwStr, chErr, strings.TrimSpace(chOut))
				}
			} else {
				return fmt.Errorf("add underlay route %s via %s: %w (%s)", cidr, gwStr, err, strings.TrimSpace(out))
			}
		}
		record(cidr)
	}
	return nil
}

// deleteUnderlayRouteLocked removes a previously installed underlay route
// without ever deleting a macOS connected link# interface route or non-IPv4
// interface route. On BSD routing tables `route delete -net <cidr> <oldgw>`
// still removes a `link#` radix entry matching `<cidr>`, so we consult the
// live kernel routing snapshot first and only delete when the kernel currently
// holds an IPv4 gateway route for `<cidr>`.
func (d *darwinVpnOSDriver) deleteUnderlayRouteLocked(cidr string, snapshot darwinRouteSnapshot) {
	p, parseErr := netip.ParsePrefix(cidr)
	if parseErr != nil || !p.IsValid() || !p.Addr().Is4() {
		return
	}
	norm := p.Masked()
	if isExactDirectLink(snapshot.directLinks, norm) {
		return
	}

	curGW, ok := snapshot.prefixGWs[norm]
	if !ok || strings.HasPrefix(curGW, "link#") {
		return
	}
	curGWAddr, err := netip.ParseAddr(curGW)
	if err != nil || !curGWAddr.Is4() {
		return
	}

	delGW := curGWAddr.String()
	if d.state.UnderlayRouteGWs != nil {
		if recorded, err := netip.ParseAddr(d.state.UnderlayRouteGWs[cidr]); err == nil && recorded.Is4() && recorded.String() == delGW {
			delGW = recorded.String()
		}
	}
	_, _ = d.runCmd("route", "-n", "delete", "-net", cidr, delGW)
}

func (d *darwinVpnOSDriver) reconcileUnderlayIfscopeRouteLocked(origIface, origGW string, need bool) error {
	if d.state.UnderlayIfscopeIface != "" && (!need || d.state.UnderlayIfscopeIface != origIface || d.state.UnderlayIfscopeGW != origGW) {
		d.deleteUnderlayIfscopeRouteLocked()
	}
	if !need {
		return nil
	}
	wasTracked := d.state.UnderlayIfscopeIface == origIface && d.state.UnderlayIfscopeGW == origGW

	out, err := d.runCmd("route", "-n", "get", "-ifscope", origIface, "default")
	if err == nil && darwinRouteGetHasIfscopeDefault(out, origIface) {
		d.state.UnderlayIfscopeIface = origIface
		d.state.UnderlayIfscopeGW = origGW
		return nil
	}
	if addOut, addErr := d.runCmd("route", "-n", "add", "-ifscope", origIface, "default", origGW); addErr != nil && !strings.Contains(addOut, "File exists") {
		if wasTracked {
			return fmt.Errorf("re-add underlay ifscope default route on %s via %s: %w (%s)", origIface, origGW, addErr, strings.TrimSpace(addOut))
		}
		return fmt.Errorf("add underlay ifscope default route on %s via %s: %w (%s)", origIface, origGW, addErr, strings.TrimSpace(addOut))
	}
	d.state.UnderlayIfscopeIface = origIface
	d.state.UnderlayIfscopeGW = origGW
	return nil
}

func (d *darwinVpnOSDriver) deleteUnderlayIfscopeRouteLocked() {
	if d.state.UnderlayIfscopeIface == "" {
		return
	}
	if d.state.UnderlayIfscopeGW != "" {
		out, err := d.runCmd("route", "-n", "delete", "-ifscope", d.state.UnderlayIfscopeIface, "default", d.state.UnderlayIfscopeGW)
		if err != nil && !strings.Contains(out, "not in table") && d.l != nil {
			d.l.Warn("Failed to delete macOS IFSCOPE underlay default route",
				"iface", d.state.UnderlayIfscopeIface,
				"gw", d.state.UnderlayIfscopeGW,
				"error", err,
				"output", strings.TrimSpace(out))
		}
	} else {
		out, err := d.runCmd("route", "-n", "delete", "-ifscope", d.state.UnderlayIfscopeIface, "default")
		if err != nil && !strings.Contains(out, "not in table") && d.l != nil {
			d.l.Warn("Failed to delete macOS IFSCOPE underlay default route",
				"iface", d.state.UnderlayIfscopeIface,
				"error", err,
				"output", strings.TrimSpace(out))
		}
	}
	d.state.UnderlayIfscopeIface = ""
	d.state.UnderlayIfscopeGW = ""
}

func darwinRouteGetHasIfscopeDefault(out, expectedIface string) bool {
	gw, iface := parseDarwinRouteGetDefault(out)
	if iface != expectedIface || !gw.IsValid() || !gw.Is4() {
		return false
	}
	var hasIfscope, hasGateway bool
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "flags:" {
			continue
		}
		raw := strings.Trim(strings.Join(fields[1:], ""), "<>")
		for _, tok := range strings.Split(raw, ",") {
			switch strings.TrimSpace(tok) {
			case "IFSCOPE":
				hasIfscope = true
			case "GATEWAY":
				hasGateway = true
			}
		}
		break
	}
	return hasIfscope && hasGateway
}

func (d *darwinVpnOSDriver) reconcileTunnelRoutesLocked(req vpnOSApplyRequest) error {
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0
	if needTun {
		if out, err := d.runCmd("ifconfig", req.TunDev); err != nil {
			return fmt.Errorf("tunnel interface %s is not up: %w (%s)", req.TunDev, err, strings.TrimSpace(out))
		}
	}
	// Preserve existing tunnel routes in-place while active on the same utun
	// device so physical underlay switches never flap 0.0.0.0/1 or split routes.
	sameTunDev := d.active && d.state.TunDev != "" && d.state.TunDev == req.TunDev
	if req.DefaultViaTunnel {
		if !(d.state.DefaultRoutes && sameTunDev) {
			for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
				_, _ = d.runCmd("route", "-n", "delete", "-net", half)
				if out, err := d.runCmd("route", "-n", "add", "-net", half, "-interface", req.TunDev); err != nil {
					return fmt.Errorf("add split-default route %s via %s: %w (%s)", half, req.TunDev, err, strings.TrimSpace(out))
				}
			}
			d.state.DefaultRoutes = true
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
			_, _ = d.runCmd("route", "-n", "delete", "-net", old)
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
		_, _ = d.runCmd("route", "-n", "delete", "-net", cidr)
		d.state.TunnelRoutes = removeRouteEntry(d.state.TunnelRoutes, cidr)
		if out, err := d.runCmd("route", "-n", "add", "-net", cidr, "-interface", req.TunDev); err != nil {
			return fmt.Errorf("add split-tunnel route %s via %s: %w (%s)", cidr, req.TunDev, err, strings.TrimSpace(out))
		}
		d.state.TunnelRoutes = append(d.state.TunnelRoutes, cidr)
	}
	d.state.TunDev = req.TunDev
	return nil
}

func removeRouteEntry(routes []string, target string) []string {
	return slices.DeleteFunc(routes, func(s string) bool { return s == target })
}

func (d *darwinVpnOSDriver) deleteDefaultTunnelRoutesLocked() {
	_, _ = d.runCmd("route", "-n", "delete", "-net", "0.0.0.0/1")
	_, _ = d.runCmd("route", "-n", "delete", "-net", "128.0.0.0/1")
	d.state.DefaultRoutes = false
}

func (d *darwinVpnOSDriver) reconcileDNSLocked(req vpnOSApplyRequest) error {
	if !req.ManageDNS || len(req.DNSServers) == 0 {
		if d.state.DNSModified {
			d.restoreDNSLocked()
		}
		return nil
	}
	svc := d.state.OrigService
	if svc == "" {
		return errors.New("cannot manage DNS: macOS network service for physical interface could not be detected")
	}
	if !d.state.DNSModified {
		out, err := d.runCmd("networksetup", "-getdnsservers", svc)
		if err != nil {
			return fmt.Errorf("read current DNS servers on %q: %w (%s)", svc, err, strings.TrimSpace(out))
		}
		saved, isEmpty, err := parseDarwinDNSOutput(out)
		if err != nil {
			return fmt.Errorf("parse current DNS servers on %q: %w", svc, err)
		}
		d.state.SavedDNS = saved
		d.state.SavedDNSEmpty = isEmpty
	}
	args := make([]string, 0, 2+len(req.DNSServers))
	args = append(args, "-setdnsservers", svc)
	applied := make([]string, len(req.DNSServers))
	for i, ip := range req.DNSServers {
		s := ip.String()
		args = append(args, s)
		applied[i] = s
	}
	if out, err := d.runCmd("networksetup", args...); err != nil {
		return fmt.Errorf("set DNS servers on %q: %w (%s)", svc, err, strings.TrimSpace(out))
	}
	d.flushDarwinDNS()
	d.state.DNSModified = true
	d.state.AppliedDNS = applied
	return nil
}

func (d *darwinVpnOSDriver) restoreDNSLocked() {
	svc := d.state.OrigService
	if svc != "" && d.state.DNSModified {
		if d.state.SavedDNSEmpty || len(d.state.SavedDNS) == 0 {
			_, _ = d.runCmd("networksetup", "-setdnsservers", svc, "empty")
		} else {
			args := append([]string{"-setdnsservers", svc}, d.state.SavedDNS...)
			_, _ = d.runCmd("networksetup", args...)
		}
		d.flushDarwinDNS()
	}
	d.state.DNSModified = false
	d.state.AppliedDNS = nil
	d.state.SavedDNS = nil
	d.state.SavedDNSEmpty = false
}

func (d *darwinVpnOSDriver) flushDarwinDNS() {
	_, _ = d.runCmd("dscacheutil", "-flushcache")
	_, _ = d.runCmd("killall", "-HUP", "mDNSResponder")
}

func (d *darwinVpnOSDriver) Restore() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.restoreLocked()
}

func (d *darwinVpnOSDriver) restoreLocked() error {
	if !d.active && !fileExists(d.statePath()) && !fileExists(d.pfTokenPath()) &&
		!d.state.PFActive && !d.state.DefaultRoutes && !d.state.DNSModified &&
		len(d.state.UnderlayRoutes) == 0 && len(d.state.TunnelRoutes) == 0 &&
		d.state.UnderlayIfscopeIface == "" {
		return nil
	}
	d.deleteDefaultTunnelRoutesLocked()
	for _, cidr := range d.state.TunnelRoutes {
		_, _ = d.runCmd("route", "-n", "delete", "-net", cidr)
	}
	snapshot := d.queryDarwinRoutes()
	for _, cidr := range d.state.UnderlayRoutes {
		d.deleteUnderlayRouteLocked(cidr, snapshot)
	}
	d.deleteUnderlayIfscopeRouteLocked()
	d.restoreDNSLocked()
	d.disablePFLocked()
	_ = os.Remove(d.statePath())

	d.active = false
	d.hasLastApplied = false
	d.lastAppliedReq = vpnOSApplyRequest{}
	d.lastAppliedPolicy = vpnOSRoutePolicy{}
	d.state = darwinPersistedState{}
	return nil
}

func (d *darwinVpnOSDriver) Status() vpnOSStatus {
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
		DNSActive:           d.state.DNSModified,
		AppliedDNS:          slices.Clone(d.state.AppliedDNS),
		LastError:           d.lastError,
	}
	active := d.active
	d.mu.Unlock()

	if st.AppliedDNS == nil {
		st.AppliedDNS = []string{}
	}
	if !active && st.ActiveGW == "" {
		if out, err := d.runCmd("route", "-n", "get", "default"); err == nil {
			gw, iface := parseDarwinRouteGetDefault(out)
			if gw.IsValid() {
				st.ActiveGW = gw.String()
			}
			st.ActiveIface = iface
			if iface != "" {
				if svcOut, err := d.runCmd("networksetup", "-listnetworkserviceorder"); err == nil {
					st.ActiveService = parseDarwinServiceForIface(svcOut, iface)
				}
			}
		}
	}
	return st
}

func (d *darwinVpnOSDriver) ProbePhysicalGateway() (string, string, bool) {
	d.mu.Lock()
	tunDev := d.state.TunDev
	runCmd := d.runCmd
	d.mu.Unlock()

	gw, iface, err := detectDarwinPhysicalGateway(runCmd, tunDev)
	if err != nil {
		return "", "", false
	}
	return gw.String(), iface, true
}

func detectDarwinPhysicalGateway(runCmd func(name string, args ...string) (string, error), excludeDev string) (netip.Addr, string, error) {
	out, routeErr := runCmd("route", "-n", "get", "default")
	if routeErr == nil {
		gw, iface := parseDarwinRouteGetDefault(out)
		if gw.IsValid() && gw.Is4() && !isExcludedDarwinGatewayIface(iface, excludeDev) {
			return gw, iface, nil
		}
	}
	nsOut, nsErr := runCmd("netstat", "-rn", "-f", "inet")
	if nsErr == nil {
		gw, iface := parseDarwinDefaultRoute(nsOut, excludeDev)
		if gw.IsValid() && gw.Is4() && !isExcludedDarwinGatewayIface(iface, excludeDev) {
			return gw, iface, nil
		}
	}
	if routeErr != nil {
		return netip.Addr{}, "", fmt.Errorf("%w: detect default gateway: %v (%s)", errNoPhysicalGateway, routeErr, strings.TrimSpace(out))
	}
	gw, iface := parseDarwinRouteGetDefault(out)
	return netip.Addr{}, "", fmt.Errorf("%w (got gw=%q iface=%q)", errNoPhysicalGateway, gw, iface)
}

// parseDarwinDefaultRoute extracts the preferred physical IPv4 default gateway
// and interface from `netstat -rn -f inet` output, preferring global non-IFSCOPE
// routes and falling back to IFSCOPE (`I`) routes when no global physical
// default route exists.
func parseDarwinDefaultRoute(out string, excludeDev string) (netip.Addr, string) {
	var ifscopeGW netip.Addr
	var ifscopeIface string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "default" {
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
		if isExcludedDarwinGatewayIface(iface, excludeDev) {
			continue
		}
		ip, err := netip.ParseAddr(gateway)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() {
			continue
		}
		if !strings.Contains(flags, "I") {
			return ip, iface
		}
		if !ifscopeGW.IsValid() {
			ifscopeGW = ip
			ifscopeIface = iface
		}
	}
	return ifscopeGW, ifscopeIface
}

func isExcludedDarwinGatewayIface(iface, excludeDev string) bool {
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

func (d *darwinVpnOSDriver) CheckExternalIP(ctx context.Context) vpnExternalIPResult {
	return checkExternalIP(ctx, defaultExternalIPEndpoints)
}

func (d *darwinVpnOSDriver) ensureStateDir() error {
	if err := os.MkdirAll(d.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state_dir %q: %w", d.stateDir, err)
	}
	return os.Chmod(d.stateDir, 0o700)
}

func (d *darwinVpnOSDriver) persistStateLocked() error {
	raw, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.statePath())
}

func (d *darwinVpnOSDriver) queryDarwinRoutes() darwinRouteSnapshot {
	out, err := d.runCmd("netstat", "-rn", "-f", "inet")
	if err != nil {
		return darwinRouteSnapshot{}
	}
	return parseDarwinRoutes(out)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
