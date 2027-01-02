package nebula

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/controlplane"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/overlay"
)

const (
	maxVpnPanelBodyBytes        = 64 << 10
	maxPhonePanelBodyBytes      = 4 << 10
	phoneSyncPollThrottle       = 15 * time.Second
	phoneSyncManualThrottle     = 5 * time.Second
	maxPhoneIssueTTLHours       = 87600
	vpnPanelDesiredStateFile    = "desired.json"
	vpnPanelPFTokenFile         = "pf.token"
	defaultVpnNetChangeDebounce = 1 * time.Second
	defaultVpnGWPollInterval    = 2 * time.Second
)

type vpnPanelPeerSummary struct {
	Total   int `json:"total"`
	Direct  int `json:"direct"`
	Relayed int `json:"relayed"`
	Lossy   int `json:"lossy"`
	BulkCut int `json:"bulkCut"`
}

type vpnPanelRouteSetSummary struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Action   string `json:"action"`
	Loaded   bool   `json:"loaded"`
	Optional bool   `json:"optional,omitempty"`
}

type vpnPanelExitClient struct {
	DefaultEnabled     bool                      `json:"defaultEnabled"`
	DefaultAction      string                    `json:"default_action"`
	ActiveExit         string                    `json:"activeExit,omitempty"`
	ManualExit         string                    `json:"manualExit,omitempty"`
	Exits              []string                  `json:"exits"`
	BlockedExits       []string                  `json:"blockedExits,omitempty"`
	ConfigBlockedExits []string                  `json:"configBlockedExits,omitempty"`
	LocalBlockedExits  []string                  `json:"localBlockedExits,omitempty"`
	AutoFailover       bool                      `json:"autoFailover"`
	AutoFailback       bool                      `json:"autoFailback"`
	LastSwitchReason   string                    `json:"lastSwitchReason,omitempty"`
	LastSwitchAt       string                    `json:"lastSwitchAt,omitempty"`
	AvailableExits     []ExitNodeView            `json:"availableExits"`
	RouteSets          []vpnPanelRouteSetSummary `json:"route_sets"`
	PendingSync        bool                      `json:"pending_sync"`
	DirectSuppressed   bool                      `json:"direct_suppressed"`
	BlockingRouteSets  []string                  `json:"blocking_route_sets"`
}

type vpnPanelPeerView struct {
	Name    string   `json:"name,omitempty"`
	VPNIP   string   `json:"vpnIP"`
	Remote  string   `json:"remote,omitempty"`
	Via     string   `json:"via,omitempty"`
	Chain   string   `json:"chain,omitempty"`
	Uplink  uint32   `json:"uplink,omitempty"`
	RTTMs   *float64 `json:"rttMs,omitempty"`
	LossPct *float64 `json:"lossPct,omitempty"`
	Bulk    string   `json:"bulk,omitempty"`
}

type vpnPanelBypassRoute struct {
	CIDR    string `json:"cidr"`
	Source  string `json:"source"`
	Comment string `json:"comment,omitempty"`
}

type vpnPanelPhoneSummary struct {
	Enabled     bool   `json:"enabled"`
	CanIssue    bool   `json:"canIssue"`
	ActiveCount int    `json:"activeCount"`
	TotalCount  int    `json:"totalCount"`
	PoolCIDR    string `json:"poolCidr,omitempty"`
}

type vpnPanelPhonesResponse struct {
	Enabled         bool        `json:"enabled"`
	CanIssue        bool        `json:"canIssue"`
	PoolCIDR        string      `json:"poolCidr,omitempty"`
	RevokeAllBefore int64       `json:"revokeAllBefore"`
	Phones          []PhoneView `json:"phones"`
}

type vpnPanelPhoneIssueRequest struct {
	Name     string `json:"name,omitempty"`
	TTLHours int    `json:"ttlHours,omitempty"`
}

type vpnPanelPhoneReissueRequest struct {
	Fingerprint   string `json:"fingerprint"`
	TTLHours      int    `json:"ttlHours,omitempty"`
	TTLHoursSnake int    `json:"ttl_hours,omitempty"`
}

type vpnPanelPhoneRevokeRequest struct {
	Scope  string `json:"scope"`
	Target string `json:"target,omitempty"`
}

type vpnPanelPhoneRevokeResponse struct {
	OK              bool        `json:"ok"`
	RevokeAllBefore int64       `json:"revokeAllBefore"`
	Phones          []PhoneView `json:"phones"`
}

type vpnPanelPhoneRenameRequest struct {
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"`
}

type vpnPanelPhoneRenameResponse struct {
	OK    bool        `json:"ok"`
	Phone PhoneRecord `json:"phone"`
}

type vpnPanelState struct {
	Self               string                `json:"self,omitempty"`
	SelfName           string                `json:"selfName,omitempty"`
	TunDev             string                `json:"tunDev,omitempty"`
	Uplinks            []statusUplink        `json:"uplinks"`
	Lighthouses        []ControlLighthouse   `json:"lighthouses"`
	PeerSummary        vpnPanelPeerSummary   `json:"peerSummary"`
	LocalExitNat       *statusExitNat        `json:"localExitNat,omitempty"`
	PhoneVpn           *vpnPanelPhoneSummary `json:"phoneVpn,omitempty"`
	OSStatus           vpnOSStatus           `json:"osStatus"`
	ExitClient         vpnPanelExitClient    `json:"exitClient"`
	AlwaysOn           bool                  `json:"alwaysOn"`
	Killswitch         bool                  `json:"killswitch"`
	BlockIPv6          bool                  `json:"blockIPv6"`
	ManageDNS          bool                  `json:"manageDNS"`
	DNSServers         []string              `json:"dnsServers"`
	BypassCIDRs        []string              `json:"bypassCIDRs"`
	PolicyRev          uint64                `json:"policyRev,omitempty"`
	RoutingProfile     string                `json:"routingProfile,omitempty"`
	SplitRoutes        []ExitSplitRoute      `json:"splitRoutes"`
	DirectPeers        []vpnPanelPeerView    `json:"directPeers"`
	RelayedPeers       []vpnPanelPeerView    `json:"relayedPeers"`
	DirectBypassRoutes []vpnPanelBypassRoute `json:"directBypassRoutes"`
}

type vpnPanelUpdateRequest struct {
	AlwaysOn            *bool     `json:"alwaysOn,omitempty"`
	DefaultEnabled      *bool     `json:"defaultEnabled,omitempty"`
	DefaultEnabledSnake *bool     `json:"default_enabled,omitempty"`
	DefaultAction       *string   `json:"defaultAction,omitempty"`
	DefaultActionSnake  *string   `json:"default_action,omitempty"`
	Exits               *[]string `json:"exits,omitempty"`
	BlockedExits        *[]string `json:"blockedExits,omitempty"`
	ActiveExit          *string   `json:"activeExit,omitempty"`
	AutoFailover        *bool     `json:"autoFailover,omitempty"`
	AutoFailback        *bool     `json:"autoFailback,omitempty"`
	Killswitch          *bool     `json:"killswitch,omitempty"`
	BlockIPv6           *bool     `json:"blockIPv6,omitempty"`
	ManageDNS           *bool     `json:"manageDNS,omitempty"`
	DNSServers          *[]string `json:"dnsServers,omitempty"`
	BypassCIDRs         *[]string `json:"bypassCIDRs,omitempty"`
}

// vpnPanelDesiredState is atomically persisted to <state_dir>/desired.json so
// Always-On mode can restore VPN routing and PF killswitch across restarts with
// zero traffic leak.
type vpnPanelDesiredState struct {
	BasePolicyRev  uint64           `json:"basePolicyRev,omitempty"`
	RoutingProfile string           `json:"routingProfile,omitempty"`
	AlwaysOn       bool             `json:"alwaysOn"`
	DefaultEnabled bool             `json:"defaultEnabled"`
	DefaultAction  string           `json:"defaultAction,omitempty"`
	Exits          []string         `json:"exits"`
	BlockedExits   []string         `json:"blockedExits,omitempty"`
	ActiveExit     string           `json:"activeExit,omitempty"`
	ManualExit     *string          `json:"manualExit,omitempty"`
	AutoFailover   bool             `json:"autoFailover"`
	AutoFailback   bool             `json:"autoFailback"`
	Killswitch     bool             `json:"killswitch"`
	BlockIPv6      bool             `json:"blockIPv6"`
	ManageDNS      bool             `json:"manageDNS"`
	DNSServers     []string         `json:"dnsServers"`
	BypassCIDRs    []string         `json:"bypassCIDRs"`
	SplitRoutes    []ExitSplitRoute `json:"splitRoutes"`
}

type vpnPanelSelectExitRequest struct {
	Exit       string `json:"exit"`
	ActiveExit string `json:"activeExit"`
}

type vpnPanelBlockExitRequest struct {
	Exit    string `json:"exit"`
	IP      string `json:"ip"`
	Blocked bool   `json:"blocked"`
}

type vpnPanelSplitRouteInput struct {
	CIDR    string `json:"cidr"`
	Via     string `json:"via,omitempty"`
	Direct  bool   `json:"direct,omitempty"`
	Comment string `json:"comment,omitempty"`
}

type vpnPanelSplitRequest struct {
	SplitRoutes []vpnPanelSplitRouteInput `json:"splitRoutes"`
}

type vpnPanelLogsResponse struct {
	Entries []logging.LogEntry `json:"entries"`
	LastSeq uint64             `json:"lastSeq"`
}

type vpnPanelStatsResponse struct {
	UptimeSec       int64                `json:"uptimeSec"`
	Tunnel          TunnelTrafficStats   `json:"tunnel"`
	Direct          *statusExitNat       `json:"direct"`
	RouteSets       []ExitRouteSetStat   `json:"routeSets"`
	RecentDecisions []ExitRecentDecision `json:"recentDecisions"`
}

type vpnPanelReloadResponse struct {
	OK              bool          `json:"ok"`
	RestartRequired bool          `json:"restartRequired"`
	RestartKeys     []string      `json:"restartKeys"`
	Error           string        `json:"error,omitempty"`
	State           vpnPanelState `json:"state"`
}

type vpnPanelConfigInfoResponse struct {
	ConfigPath string `json:"configPath"`
	StateDir   string `json:"stateDir"`
	BinaryPath string `json:"binaryPath"`
	Version    string `json:"version"`
	PID        int    `json:"pid"`
	CanReload  bool   `json:"canReload"`
}

// vpnPanel serves a strictly loopback-bound local HTTP control panel for
// managing exit_client Active-Standby routing, split routing, and host OS
// killswitch/DNS integration.
type vpnPanel struct {
	l         *slog.Logger
	ctx       context.Context
	c         *config.C
	ctrl      *Control
	driver    vpnOSDriver
	csrfToken string
	startedAt time.Time

	applyMu            sync.Mutex
	lastAppliedExitGen uint64

	startupRecovered   bool
	netChangeCh        chan struct{}
	onChangeCh         chan struct{}
	netChangeDebounce  time.Duration
	gwPollInterval     time.Duration
	onNetworkReapplied func()
	lastPhoneSyncReq   atomic.Int64
	exitLoadRunner     atomic.Pointer[exitLoadRunnerHolder]

	mu                sync.Mutex
	cfg               vpnPanelConfig
	basePolicyRev     uint64
	routingProfile    string
	alwaysOn          bool
	killswitch        bool
	blockIPv6         bool
	manageDNS         bool
	dnsServers        []netip.Addr
	bypassCIDRs       []netip.Prefix
	lastAppliedGW     string
	lastAppliedIface  string
	osActive          bool
	pendingNetReapply bool
	srv               *http.Server
	boundAddr         string
	boundPort         string
	bindErr           error
	stopCh            chan struct{}
	started           bool
	closed            bool
	wg                sync.WaitGroup
}

func newVpnPanelFromConfig(ctx context.Context, l *slog.Logger, c *config.C, ctrl *Control, cfg vpnPanelConfig, driver vpnOSDriver) (*vpnPanel, error) {
	if err := validateLoopbackListen(cfg.Listen); err != nil {
		return nil, err
	}
	if l == nil {
		l = slog.Default()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if driver == nil {
		driver = newVpnOSDriver(l, cfg.StateDir)
	}
	token, err := generateCSRFToken()
	if err != nil {
		return nil, err
	}
	p := &vpnPanel{
		l:                 l,
		ctx:               ctx,
		c:                 c,
		ctrl:              ctrl,
		driver:            driver,
		csrfToken:         token,
		startedAt:         time.Now(),
		cfg:               cfg,
		alwaysOn:          cfg.AlwaysOn,
		dnsServers:        slices.Clone(cfg.DNS),
		bypassCIDRs:       slices.Clone(cfg.BypassCIDRs),
		stopCh:            make(chan struct{}),
		netChangeCh:       make(chan struct{}, 1),
		onChangeCh:        make(chan struct{}, 1),
		netChangeDebounce: defaultVpnNetChangeDebounce,
		gwPollInterval:    defaultVpnGWPollInterval,
	}
	if c != nil {
		c.RegisterReloadCallback(p.reloadConfig)
	}
	return p, nil
}

func (p *vpnPanel) reloadConfig(c *config.C, r *config.Reload) {
	if r != nil {
		r.RestartRequiredIfChanged("vpn_panel.enabled", "vpn_panel.listen", "vpn_panel.state_dir")
	}
	dnsChanged := c.HasChanged("vpn_panel.dns")
	bypassChanged := c.HasChanged("vpn_panel.bypass_cidrs")
	alwaysOnChanged := c.HasChanged("vpn_panel.always_on")
	meshDNSChanged := c.HasChanged("mesh_dns")
	if !dnsChanged && !bypassChanged && !alwaysOnChanged && !meshDNSChanged {
		return
	}
	var (
		dns      []netip.Addr
		bypass   []netip.Prefix
		alwaysOn bool
		err      error
	)
	if dnsChanged {
		if dns, err = parseVpnPanelDNS(c); err != nil {
			p.l.Error("Failed to reload vpn_panel.dns", "error", err)
			if r != nil {
				r.Failed()
			}
			return
		}
	}
	if bypassChanged {
		if bypass, err = parseVpnPanelBypassCIDRs(c); err != nil {
			p.l.Error("Failed to reload vpn_panel.bypass_cidrs", "error", err)
			if r != nil {
				r.Failed()
			}
			return
		}
	}
	if alwaysOnChanged {
		if alwaysOn, err = parseExitNatBool(c, "vpn_panel.always_on", false); err != nil {
			p.l.Error("Failed to reload vpn_panel.always_on", "error", err)
			if r != nil {
				r.Failed()
			}
			return
		}
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if dnsChanged {
		p.dnsServers = dns
	}
	if bypassChanged {
		p.bypassCIDRs = bypass
	}
	if alwaysOnChanged {
		p.alwaysOn = alwaysOn
	}
	wasOSActive := p.osActive || p.pendingNetReapply
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	curDNS, curBypass := slices.Clone(p.dnsServers), slices.Clone(p.bypassCIDRs)
	dnsCount, bypassCount, curAlwaysOn := len(p.dnsServers), len(p.bypassCIDRs), p.alwaysOn
	p.mu.Unlock()

	ec := p.exitClient()
	var snap ExitClientSnapshot
	if ec != nil {
		snap = ec.Snapshot(time.Now())
		ec.SetPinnedViaIPs(desiredPinnedDNSIPs(snap.DefaultAction, mdns, curDNS))
		snap = ec.Snapshot(time.Now())
	}
	applyReq := p.buildOSApplyRequest(snap, ks, v6, mdns, curDNS, curBypass)
	if p.c == nil && c != nil {
		applyReq.DirectDNSUpstreams = collectMeshDNSDirectUpstreamIPs(c)
	}
	if wasOSActive || !applyReq.isEmpty() {
		policy := p.buildOSRoutePolicy(ec, snap, v6, mdns, curDNS)
		if err := p.applyOSWithPolicy(applyReq, policy); err != nil {
			p.mu.Lock()
			p.pendingNetReapply = true
			p.mu.Unlock()
			if errors.Is(err, errNoPhysicalGateway) {
				p.l.Info("Physical default gateway temporarily unavailable during config reload; deferring OS refresh until gateway appears", "error", err)
			} else {
				p.l.Warn("Failed to refresh vpn_panel OS routes/PF after config reload", "error", err)
			}
		} else if ec != nil {
			p.lastAppliedExitGen = snap.Gen
		}
	}

	p.l.Info("Reloaded vpn_panel defaults", "alwaysOn", curAlwaysOn, "dnsCount", dnsCount, "bypassCount", bypassCount, "meshDNSChanged", meshDNSChanged)
}

func (p *vpnPanel) Start() {
	if p == nil {
		return
	}
	p.restoreDesiredOrRecover()

	p.mu.Lock()
	if p.started || p.closed || p.ctx.Err() != nil {
		p.mu.Unlock()
		return
	}
	addr := p.cfg.Listen
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		p.bindErr = err
		p.mu.Unlock()
		p.l.Error("Failed to start vpn_panel listener", "listen", addr, "error", err)
		return
	}
	p.started = true
	p.boundAddr = ln.Addr().String()
	if _, port, err := net.SplitHostPort(p.boundAddr); err == nil {
		p.boundPort = port
	}
	srv := &http.Server{
		Handler:           p.handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	p.srv = srv
	if p.onChangeCh == nil {
		p.onChangeCh = make(chan struct{}, 1)
	}
	ec := p.exitClient()
	wgCount := 3
	if ec != nil {
		wgCount = 4
	}
	p.wg.Add(wgCount)
	p.mu.Unlock()

	if ec != nil {
		ec.SetOnChange(p.onExitClientChange)
		ec.SetOnDynamicRoutesChange(p.syncDynamicDirectPF)
		go p.onChangeLoop()
	}
	go func() {
		defer p.wg.Done()
		p.l.Info("VPN control panel listening", "url", "http://"+p.boundAddr)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.mu.Lock()
			p.bindErr = err
			p.boundAddr = ""
			p.mu.Unlock()
			p.l.Error("VPN control panel listener stopped", "error", err)
		}
	}()
	go func() {
		defer p.wg.Done()
		select {
		case <-p.ctx.Done():
			p.shutdownHTTP()
		case <-p.stopCh:
		}
	}()
	go p.networkChangeLoop()
}

func (p *vpnPanel) shutdownHTTP() {
	p.mu.Lock()
	srv := p.srv
	p.srv = nil
	p.mu.Unlock()
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// Close shuts down the HTTP listener, waits for background goroutines, and
// restores any OS routes, PF killswitch, or DNS changes applied by the panel
// unless Always-On + Killswitch are both active (zero-leak restart mode).
func (p *vpnPanel) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()

	if ec := p.exitClient(); ec != nil {
		ec.SetOnChange(nil)
		ec.SetOnDynamicRoutesChange(nil)
	}

	close(p.stopCh)

	p.shutdownHTTP()
	p.wg.Wait()

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	keepKillswitch := p.alwaysOn && p.killswitch
	stateDir := p.cfg.StateDir
	p.mu.Unlock()

	if !keepKillswitch {
		keepKillswitch = p.hasPersistedAlwaysOnKillswitch(stateDir)
	}

	if keepKillswitch {
		p.l.Warn("vpn_panel always_on + killswitch active: preserving PF killswitch across shutdown/restart (manual recovery: `sudo nebula -vpn-restore` or `sudo pfctl -f /etc/pf.conf`)",
			"stateDir", stateDir,
		)
		return nil
	}
	p.mu.Lock()
	p.osActive = false
	p.pendingNetReapply = false
	p.mu.Unlock()
	if p.driver != nil {
		return p.driver.Restore()
	}
	return nil
}

func (p *vpnPanel) onExitClientChange() {
	if p == nil || p.onChangeCh == nil {
		return
	}
	select {
	case p.onChangeCh <- struct{}{}:
	default:
	}
}

func (p *vpnPanel) onChangeLoop() {
	defer p.wg.Done()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.stopCh:
			return
		case <-p.onChangeCh:
			p.refreshOSOnExitChange()
		}
	}
}

func (p *vpnPanel) refreshOSOnExitChange() {
	ec := p.exitClient()
	if ec == nil {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	osActive := p.osActive
	pendingNetReapply := p.pendingNetReapply
	alwaysOn := p.alwaysOn
	stateDir := p.cfg.StateDir
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	dns, bypass := slices.Clone(p.dnsServers), slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	snap := ec.Snapshot(time.Now())
	p.syncDesiredActiveExitOnChangeLocked(ec, snap, stateDir, alwaysOn)

	if !osActive || pendingNetReapply || snap.Gen <= p.lastAppliedExitGen {
		return
	}
	applyReq := p.buildOSApplyRequest(snap, ks, v6, mdns, dns, bypass)
	policy := p.buildOSRoutePolicy(ec, snap, v6, mdns, dns)
	if err := p.applyOSWithPolicy(applyReq, policy); err != nil {
		p.mu.Lock()
		p.pendingNetReapply = true
		p.mu.Unlock()
		if errors.Is(err, errNoPhysicalGateway) {
			p.l.Info("Physical default gateway temporarily unavailable during exit_client change; deferring OS refresh until gateway appears", "error", err)
		} else {
			p.l.Warn("Failed to refresh vpn_panel OS routes/PF after exit_client change", "error", err)
		}
		return
	}
	p.lastAppliedExitGen = snap.Gen
}

func (p *vpnPanel) syncDesiredActiveExitOnChangeLocked(ec *exitClient, snap ExitClientSnapshot, stateDir string, alwaysOn bool) {
	ds, found, err := loadVpnPanelDesiredState(stateDir)
	if err != nil {
		return
	}
	var activeStr string
	if snap.ActiveExit.IsValid() {
		activeStr = snap.ActiveExit.String()
	}
	manualStr := snap.ManualExit
	if found {
		if ds.ActiveExit == activeStr && ds.ManualExit != nil && *ds.ManualExit == manualStr {
			return
		}
		ds.ActiveExit = activeStr
		ds.ManualExit = &manualStr
		if err := saveVpnPanelDesiredState(stateDir, ds); err != nil {
			p.l.Warn("Failed to update activeExit in vpn_panel desired.json", "error", err)
		}
		return
	}
	if alwaysOn {
		if err := p.persistDesiredStateLocked(ec); err != nil {
			p.l.Warn("Failed to persist vpn_panel desired.json after activeExit change", "error", err)
		}
	}
}

// OnNetworkChange signals the panel that host network interfaces or routes
// changed (e.g. Wi-Fi switch on macOS). Coalesced and debounced in background.
func (p *vpnPanel) OnNetworkChange() {
	if p == nil || p.netChangeCh == nil {
		return
	}
	select {
	case p.netChangeCh <- struct{}{}:
	default:
	}
}

func (p *vpnPanel) networkChangeLoop() {
	defer p.wg.Done()
	var tickCh <-chan time.Time
	if p.driver != nil && p.driver.Capabilities().Supported && p.driver.Capabilities().RouteSupported && p.gwPollInterval > 0 {
		ticker := time.NewTicker(p.gwPollInterval)
		defer ticker.Stop()
		tickCh = ticker.C
	}
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.stopCh:
			return
		case <-p.netChangeCh:
			if !p.waitNetChangeDebounce() {
				return
			}
			// Drain any additional signal queued during the debounce window.
			p.drainNetChangeCh()
			p.reapplyOnNetworkChange()
		case <-tickCh:
			if p.pollPhysicalGateway() {
				// Drain any stale queued network-change signal so we do not
				// redundantly re-apply after the debounce window.
				p.drainNetChangeCh()
			}
		}
	}
}

func (p *vpnPanel) drainNetChangeCh() {
	if p.netChangeCh == nil {
		return
	}
	for {
		select {
		case <-p.netChangeCh:
		default:
			return
		}
	}
}

func (p *vpnPanel) isOSProtectionActive() bool {
	p.mu.Lock()
	if p.closed || (!p.osActive && !p.pendingNetReapply) {
		p.mu.Unlock()
		return false
	}
	active := p.killswitch || p.blockIPv6 || p.manageDNS
	p.mu.Unlock()
	if active {
		return true
	}
	if ec := p.exitClient(); ec != nil {
		snap := ec.Snapshot(time.Now())
		if isDefaultActionActive(snap.DefaultAction) || len(snap.SplitRoutes) > 0 || len(snap.RouteSets) > 0 {
			return true
		}
	}
	return false
}

// pollPhysicalGateway checks the live physical default gateway when OS-level
// protection is active, catching delayed DHCP and interface-priority switches
// (such as unplugging Ethernet while Wi-Fi is already connected) even when
// RTM_NEWADDR does not fire.
func (p *vpnPanel) pollPhysicalGateway() bool {
	if !p.isOSProtectionActive() || p.driver == nil {
		return false
	}
	gw, iface, ok := p.driver.ProbePhysicalGateway()
	if !ok {
		p.mu.Lock()
		if !p.pendingNetReapply {
			p.pendingNetReapply = true
			p.l.Info("Physical default gateway unavailable; staying fail-closed until a gateway appears")
		}
		p.mu.Unlock()
		return false
	}
	p.mu.Lock()
	needsReapply := p.pendingNetReapply || gw != p.lastAppliedGW || iface != p.lastAppliedIface
	p.mu.Unlock()
	if !needsReapply {
		return false
	}
	p.reapplyOnNetworkChange()
	return true
}

func (p *vpnPanel) waitNetChangeDebounce() bool {
	if p.netChangeDebounce <= 0 {
		return true
	}
	t := time.NewTimer(p.netChangeDebounce)
	defer t.Stop()
	select {
	case <-p.ctx.Done():
		return false
	case <-p.stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (p *vpnPanel) reapplyOnNetworkChange() {
	if !p.reapplyOSOnNetworkChange() {
		return
	}
	p.mu.Lock()
	cb := p.onNetworkReapplied
	p.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (p *vpnPanel) reapplyOSOnNetworkChange() bool {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	if p.closed || (!p.osActive && !p.pendingNetReapply) {
		p.mu.Unlock()
		return false
	}
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	dns, bypass := slices.Clone(p.dnsServers), slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	var snap ExitClientSnapshot
	ec := p.exitClient()
	if ec != nil {
		snap = ec.Snapshot(time.Now())
	}
	req := p.buildOSApplyRequest(snap, ks, v6, mdns, dns, bypass)
	if req.isEmpty() || p.driver == nil {
		p.mu.Lock()
		p.pendingNetReapply = false
		p.mu.Unlock()
		return false
	}
	policy := p.buildOSRoutePolicy(ec, snap, v6, mdns, dns)
	if err := p.applyOSWithPolicy(req, policy); err != nil {
		p.mu.Lock()
		p.pendingNetReapply = true
		p.mu.Unlock()
		if errors.Is(err, errNoPhysicalGateway) {
			p.l.Info("Physical default gateway temporarily unavailable; staying fail-closed and retrying automatically", "error", err)
		} else {
			p.l.Warn("Failed to refresh vpn_panel OS routes/PF after network change", "error", err)
		}
		return false
	}
	p.lastAppliedExitGen = snap.Gen
	st := p.driver.Status()
	p.l.Info("Refreshed vpn_panel OS routes/PF in-place after network change",
		"gw", st.ActiveGW,
		"iface", st.ActiveIface,
		"underlayPeers", len(req.UnderlayPeers),
		"killswitch", req.Killswitch,
	)
	return true
}

func (p *vpnPanel) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.serveIndex)
	mux.HandleFunc("/api/state", p.serveState)
	mux.HandleFunc("/api/vpn", p.serveVpnUpdate)
	mux.HandleFunc("/api/exit/select", p.serveSelectExit)
	mux.HandleFunc("/api/exit/block", p.serveBlockExit)
	mux.HandleFunc("/api/exit/explain", p.serveExitExplain)
	mux.HandleFunc("/api/split", p.serveSplitUpdate)
	mux.HandleFunc("/api/external-ip", p.serveExternalIP)
	mux.HandleFunc("/api/load-test", p.serveLoadTest)
	mux.HandleFunc("/api/phones", p.servePhonesList)
	mux.HandleFunc("/api/phones/issue", p.servePhonesIssue)
	mux.HandleFunc("/api/phones/reissue", p.servePhonesReissue)
	mux.HandleFunc("/api/phones/rename", p.servePhonesRename)
	mux.HandleFunc("/api/phones/revoke", p.servePhonesRevoke)
	mux.HandleFunc("/api/phones/sync", p.servePhonesSync)
	mux.HandleFunc("/api/desktop/import/inspect", p.serveDesktopImportInspect)
	mux.HandleFunc("/api/desktop/import/save", p.serveDesktopImportSave)
	mux.HandleFunc("/api/logs", p.serveLogs)
	mux.HandleFunc("/api/stats", p.serveStats)
	mux.HandleFunc("/api/reload", p.serveReload)
	mux.HandleFunc("/api/config/info", p.serveConfigInfo)
	return p.securityMiddleware(mux)
}

func (p *vpnPanel) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		p.mu.Lock()
		boundPort := p.boundPort
		p.mu.Unlock()

		if !isLoopbackHostHeader(r.Host, boundPort) {
			writePanelError(w, r, http.StatusForbidden, "forbidden host header")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !p.checkCSRFToken(r.Header.Get("X-Nebula-Token")) {
				writePanelError(w, r, http.StatusForbidden, "invalid or missing X-Nebula-Token")
				return
			}
			if !checkOriginMatchesHost(r.Header.Get("Origin"), r.Host) {
				writePanelError(w, r, http.StatusForbidden, "forbidden origin header")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (p *vpnPanel) checkCSRFToken(got string) bool {
	if len(got) != len(p.csrfToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(p.csrfToken)) == 1
}

func (p *vpnPanel) serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(renderVpnPanelHTML(p.csrfToken)))
}

func (p *vpnPanel) serveState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		return
	}
	writePanelJSON(w, http.StatusOK, p.buildState(time.Now()))
}

const (
	defaultVpnPanelLogsLimit = 200
	maxVpnPanelLogsLimit     = logging.DefaultRingCapacity
)

func (p *vpnPanel) serveLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	q := r.URL.Query()
	var since uint64
	if rawSince := strings.TrimSpace(q.Get("since")); rawSince != "" {
		parsed, err := strconv.ParseUint(rawSince, 10, 64)
		if err != nil {
			writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid since %q", rawSince))
			return
		}
		since = parsed
	}

	limit := defaultVpnPanelLogsLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid limit %q", rawLimit))
			return
		}
		if parsed > maxVpnPanelLogsLimit {
			parsed = maxVpnPanelLogsLimit
		}
		limit = parsed
	}

	level := strings.ToLower(strings.TrimSpace(q.Get("level")))
	if level != "" {
		if _, err := logging.ParseLevel(level); err != nil {
			writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid level %q", level))
			return
		}
	}

	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}

	entries, lastSeq := logging.Entries(p.l, since, limit, level)
	if entries == nil {
		entries = []logging.LogEntry{}
	}
	writePanelJSON(w, http.StatusOK, vpnPanelLogsResponse{
		Entries: entries,
		LastSeq: lastSeq,
	})
}

func (p *vpnPanel) serveStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}

	started := p.startedAt
	var (
		tunnel TunnelTrafficStats
		direct *statusExitNat
	)
	if p.ctrl != nil {
		tunnel = p.ctrl.TrafficStats()
		if df := p.ctrl.DirectForwarder(); df != nil {
			if st := df.Status(); st != nil {
				copied := *st
				// Normalize exitNat's TUN-side RX/TX to host perspective (tx = upload, rx = download) to match stats.tunnel.
				copied.RxPackets, copied.TxPackets = st.TxPackets, st.RxPackets
				copied.RxBytes, copied.TxBytes = st.TxBytes, st.RxBytes
				direct = &copied
			}
		}
		if p.ctrl.f != nil && !p.ctrl.f.createTime.IsZero() {
			started = p.ctrl.f.createTime
		}
	}
	uptimeSec := int64(time.Since(started) / time.Second)
	if uptimeSec < 0 {
		uptimeSec = 0
	}

	routeSets := []ExitRouteSetStat{}
	recentDecisions := []ExitRecentDecision{}
	if ec := p.exitClient(); ec != nil {
		if rs := ec.RouteSetStats(); rs != nil {
			routeSets = rs
		}
		if rd := ec.RecentDecisions(); rd != nil {
			recentDecisions = rd
		}
	}

	writePanelJSON(w, http.StatusOK, vpnPanelStatsResponse{
		UptimeSec:       uptimeSec,
		Tunnel:          tunnel,
		Direct:          direct,
		RouteSets:       routeSets,
		RecentDecisions: recentDecisions,
	})
}

func (p *vpnPanel) serveReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if p.c == nil || p.c.Path() == "" {
		writePanelJSON(w, http.StatusUnprocessableEntity, vpnPanelReloadResponse{
			OK:          false,
			RestartKeys: []string{},
			Error:       "config path is not configured for live reload",
			State:       p.buildState(time.Now()),
		})
		return
	}

	res := p.c.ReloadConfig()
	res.Log(p.l)

	restartKeys := res.RestartKeys
	if restartKeys == nil {
		restartKeys = []string{}
	}
	st := p.buildState(time.Now())

	switch {
	case res.Err != nil:
		writePanelJSON(w, http.StatusUnprocessableEntity, vpnPanelReloadResponse{
			OK:              false,
			RestartRequired: res.RestartRequired,
			RestartKeys:     restartKeys,
			Error:           res.Err.Error(),
			State:           st,
		})
	case res.Failed:
		writePanelJSON(w, http.StatusInternalServerError, vpnPanelReloadResponse{
			OK:              false,
			RestartRequired: res.RestartRequired,
			RestartKeys:     restartKeys,
			Error:           res.String(),
			State:           st,
		})
	default:
		writePanelJSON(w, http.StatusOK, vpnPanelReloadResponse{
			OK:              true,
			RestartRequired: res.RestartRequired,
			RestartKeys:     restartKeys,
			State:           st,
		})
	}
}

func (p *vpnPanel) serveConfigInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}

	var configPath string
	if p.c != nil {
		configPath = p.c.Path()
	}
	p.mu.Lock()
	stateDir := resolvedVpnPanelStateDir(p.cfg.StateDir)
	p.mu.Unlock()

	exePath, _ := os.Executable()
	version := ""
	if p.ctrl != nil && p.ctrl.f != nil && p.ctrl.f.version != "" {
		version = p.ctrl.f.version
	} else {
		version = moduleVersion()
	}

	writePanelJSON(w, http.StatusOK, vpnPanelConfigInfoResponse{
		ConfigPath: configPath,
		StateDir:   stateDir,
		BinaryPath: exePath,
		Version:    version,
		PID:        os.Getpid(),
		CanReload:  configPath != "",
	})
}

func (p *vpnPanel) serveVpnUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req vpnPanelUpdateRequest
	if err := decodePanelJSON(w, r, &req); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	st, code, err := p.applyUpdateWithStatus("apply_update", req, nil)
	if err != nil {
		writePanelError(w, r, code, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, st)
}

func (p *vpnPanel) BoundAddr() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.bindErr != nil {
		return ""
	}
	if p.boundAddr != "" {
		return p.boundAddr
	}
	return p.cfg.Listen
}

func (p *vpnPanel) State() vpnPanelState {
	return p.buildState(time.Now())
}

func (p *vpnPanel) ApplyUpdate(req vpnPanelUpdateRequest) (vpnPanelState, error) {
	st, _, err := p.applyUpdateWithStatus("apply_update", req, nil)
	return st, err
}

func (p *vpnPanel) DisableVpn(clearSplit bool) (vpnPanelState, error) {
	off := false
	req := vpnPanelUpdateRequest{
		DefaultEnabled: &off,
		Killswitch:     &off,
		AlwaysOn:       &off,
		ManageDNS:      &off,
		BlockIPv6:      &off,
	}
	var split *[]ExitSplitRoute
	if clearSplit {
		empty := []ExitSplitRoute{}
		split = &empty
	}
	st, _, err := p.applyUpdateWithStatus("disable_vpn", req, split)
	return st, err
}

func (p *vpnPanel) logStateMutation(action string, st vpnPanelState) {
	p.l.Info("vpn_panel state updated",
		"action", action,
		"defaultEnabled", st.ExitClient.DefaultEnabled,
		"defaultAction", st.ExitClient.DefaultAction,
		"killswitch", st.Killswitch,
		"alwaysOn", st.AlwaysOn,
		"blockIPv6", st.BlockIPv6,
		"manageDNS", st.ManageDNS,
		"activeExit", st.ExitClient.ActiveExit,
		"splitCount", len(st.SplitRoutes),
	)
}

func (p *vpnPanel) applyUpdateWithStatus(action string, req vpnPanelUpdateRequest, splitRoutes *[]ExitSplitRoute) (vpnPanelState, int, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, http.StatusServiceUnavailable, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	code, err := p.applyVpnUpdateLocked(ec, req, splitRoutes)
	if err != nil {
		return vpnPanelState{}, code, err
	}
	st := p.buildState(time.Now())
	p.logStateMutation(action, st)
	return st, http.StatusOK, nil
}

func (p *vpnPanel) applyVpnUpdateLocked(ec *exitClient, req vpnPanelUpdateRequest, splitRoutes *[]ExitSplitRoute) (int, error) {
	ecUpdate, err := buildExitClientUpdate(req)
	if err != nil {
		return http.StatusBadRequest, err
	}
	if splitRoutes != nil {
		ecUpdate.SplitRoutes = splitRoutes
	}

	p.mu.Lock()
	nextAlwaysOn := p.alwaysOn
	nextKS := p.killswitch
	nextV6 := p.blockIPv6
	nextManageDNS := p.manageDNS
	nextDNS := slices.Clone(p.dnsServers)
	nextBypass := slices.Clone(p.bypassCIDRs)
	prevManageDNSInitial := p.manageDNS
	prevDNSInitial := slices.Clone(p.dnsServers)
	prevPendingNetReapply := p.pendingNetReapply
	p.mu.Unlock()

	if req.AlwaysOn != nil {
		nextAlwaysOn = *req.AlwaysOn
	}
	if req.Killswitch != nil {
		nextKS = *req.Killswitch
	}
	if req.BlockIPv6 != nil {
		nextV6 = *req.BlockIPv6
	}
	if req.ManageDNS != nil {
		nextManageDNS = *req.ManageDNS
	}
	if req.DNSServers != nil {
		if nextDNS, err = parseDNSAddrStrings("dnsServers", *req.DNSServers); err != nil {
			return http.StatusBadRequest, err
		}
	}
	if req.BypassCIDRs != nil {
		if nextBypass, err = parseBypassPrefixStrings("bypassCIDRs", *req.BypassCIDRs); err != nil {
			return http.StatusBadRequest, err
		}
	}

	prevSnap := ec.Snapshot(time.Now())
	if _, err := ec.configureWithGen(ecUpdate); err != nil {
		return http.StatusBadRequest, err
	}
	newSnap := ec.Snapshot(time.Now())
	if newSnap.DefaultAction == "exit" && !newSnap.ActiveExit.IsValid() {
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return http.StatusBadRequest, errors.New("cannot enable VPN without at least one exit node")
	}
	if newSnap.DefaultAction == "direct" && exitClientDirectMode(ec) == "" {
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return http.StatusBadRequest, errors.New("cannot set default_action to \"direct\" without exit_client.direct_mode configured")
	}
	if newSnap.DefaultAction == "direct" && nextManageDNS && len(newSnap.Exits) == 0 {
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return http.StatusBadRequest, errors.New("cannot enable manage_dns under default_action \"direct\" without at least one exit node")
	}

	prevPinnedDNS := desiredPinnedDNSIPs(prevSnap.DefaultAction, prevManageDNSInitial, prevDNSInitial)
	ec.SetPinnedViaIPs(desiredPinnedDNSIPs(newSnap.DefaultAction, nextManageDNS, nextDNS))
	newSnap = ec.Snapshot(time.Now())

	applyReq := p.buildOSApplyRequest(newSnap, nextKS, nextV6, nextManageDNS, nextDNS, nextBypass)
	policy := p.buildOSRoutePolicy(ec, newSnap, nextV6, nextManageDNS, nextDNS)
	if err := p.applyOSWithPolicy(applyReq, policy); err != nil {
		p.mu.Lock()
		if !errors.Is(err, errNoPhysicalGateway) || !p.osActive {
			p.pendingNetReapply = prevPendingNetReapply
		}
		p.mu.Unlock()
		ec.SetPinnedViaIPs(prevPinnedDNS)
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return http.StatusInternalServerError, fmt.Errorf("OS apply failed (rolled back): %w", err)
	}
	p.lastAppliedExitGen = newSnap.Gen

	p.mu.Lock()
	prevAlwaysOn := p.alwaysOn
	prevKS := p.killswitch
	prevV6 := p.blockIPv6
	prevManageDNS := p.manageDNS
	prevDNS := p.dnsServers
	prevBypass := p.bypassCIDRs
	p.alwaysOn = nextAlwaysOn
	p.killswitch = nextKS
	p.blockIPv6 = nextV6
	p.manageDNS = nextManageDNS
	p.dnsServers = nextDNS
	p.bypassCIDRs = nextBypass
	p.mu.Unlock()

	if err := p.persistDesiredStateLocked(ec); err != nil {
		if nextAlwaysOn || prevAlwaysOn {
			p.mu.Lock()
			p.alwaysOn = prevAlwaysOn
			p.killswitch = prevKS
			p.blockIPv6 = prevV6
			p.manageDNS = prevManageDNS
			p.dnsServers = prevDNS
			p.bypassCIDRs = prevBypass
			p.mu.Unlock()
			ec.SetPinnedViaIPs(prevPinnedDNS)
			rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap))
			if rbErr == nil {
				p.lastAppliedExitGen = rolledGen
			}
			rbPolicy := p.buildOSRoutePolicy(ec, prevSnap, prevV6, prevManageDNS, prevDNS)
			if osErr := p.applyOSWithPolicy(p.buildOSApplyRequest(prevSnap, prevKS, prevV6, prevManageDNS, prevDNS, prevBypass), rbPolicy); osErr != nil {
				p.mu.Lock()
				if !errors.Is(osErr, errNoPhysicalGateway) || !p.osActive {
					p.pendingNetReapply = prevPendingNetReapply
				}
				p.mu.Unlock()
			}
			return http.StatusInternalServerError, fmt.Errorf("failed to persist Always-On desired state: %w", err)
		}
		p.l.Warn("Failed to persist vpn_panel desired state", "error", err)
	}
	return http.StatusOK, nil
}

func normalizeRuntimePolicyField(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "default_action", "defaultaction":
		return "default_action"
	case "exits":
		return "exits"
	case "blocked_exits", "blockedexits":
		return "blocked_exits"
	case "dns_servers", "dnsservers":
		return "dns_servers"
	case "bypass_cidrs", "bypasscidrs":
		return "bypass_cidrs"
	case "always_on", "alwayson", "always_on_default":
		return "always_on"
	case "killswitch", "killswitch_default":
		return "killswitch"
	case "block_ipv6", "blockipv6", "block_ipv6_default":
		return "block_ipv6"
	case "manage_dns", "managedns", "manage_dns_default":
		return "manage_dns"
	case "routing_profile", "routingprofile":
		return "routing_profile"
	default:
		return ""
	}
}

// ApplyRuntimePolicy reconciles a versioned control-plane RuntimePolicy with
// local user state in desired.json and applies OS/PF/DNS changes live without
// restarting the daemon.
func (p *vpnPanel) ApplyRuntimePolicy(policy *controlplane.RuntimePolicy) error {
	if p == nil || policy == nil {
		return nil
	}
	ec := p.exitClient()
	if ec == nil {
		return errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	curBaseRev := p.basePolicyRev
	if policy.PolicyRev > 0 && policy.PolicyRev <= curBaseRev && !policy.ForceApply {
		p.mu.Unlock()
		return nil
	}
	prevAlwaysOnInitial := p.alwaysOn
	nextAlwaysOn := p.alwaysOn
	nextKS := p.killswitch
	nextV6 := p.blockIPv6
	nextManageDNS := p.manageDNS
	nextDNS := slices.Clone(p.dnsServers)
	nextBypass := slices.Clone(p.bypassCIDRs)
	nextRoutingProfile := p.routingProfile
	prevManageDNSInitial := p.manageDNS
	prevDNSInitial := slices.Clone(p.dnsServers)
	prevPendingNetReapply := p.pendingNetReapply
	p.mu.Unlock()

	enforced := make(map[string]bool, len(policy.EnforcedFields))
	for _, raw := range policy.EnforcedFields {
		if norm := normalizeRuntimePolicyField(raw); norm != "" {
			enforced[norm] = true
		}
	}

	prevSnap := ec.Snapshot(time.Now())
	prevDefaultAction := strings.TrimSpace(prevSnap.DefaultAction)

	var ecUpdate ExitClientUpdate
	if act := strings.TrimSpace(policy.DefaultAction); act != "" &&
		(enforced["default_action"] || policy.ForceApply || curBaseRev == 0 || (prevAlwaysOnInitial && prevDefaultAction != "off")) {
		ecUpdate.DefaultAction = &act
	}
	if len(policy.Exits) > 0 || enforced["exits"] || (policy.ForceApply && policy.Exits != nil) {
		exits := make([]netip.Addr, 0, len(policy.Exits))
		for i, raw := range policy.Exits {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				return fmt.Errorf("runtime_policy.exits[%d] %q: %w", i, raw, err)
			}
			exits = append(exits, ip.Unmap())
		}
		ecUpdate.Exits = &exits
	}
	if len(policy.BlockedExits) > 0 || enforced["blocked_exits"] || (policy.ForceApply && policy.BlockedExits != nil) {
		blocked := make([]netip.Addr, 0, len(policy.BlockedExits))
		for i, raw := range policy.BlockedExits {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				return fmt.Errorf("runtime_policy.blocked_exits[%d] %q: %w", i, raw, err)
			}
			blocked = append(blocked, ip.Unmap())
		}
		ecUpdate.BlockedExits = &blocked
	}
	if len(policy.DNSServers) > 0 || enforced["dns_servers"] || (policy.ForceApply && policy.DNSServers != nil) {
		parsedDNS, err := parseDNSAddrStrings("runtime_policy.dns_servers", policy.DNSServers)
		if err != nil {
			return err
		}
		nextDNS = parsedDNS
	}
	if len(policy.BypassCIDRs) > 0 || enforced["bypass_cidrs"] || (policy.ForceApply && policy.BypassCIDRs != nil) {
		parsedBypass, err := parseBypassPrefixStrings("runtime_policy.bypass_cidrs", policy.BypassCIDRs)
		if err != nil {
			return err
		}
		nextBypass = parsedBypass
	}
	if rp := strings.TrimSpace(policy.RoutingProfile); rp != "" || enforced["routing_profile"] {
		nextRoutingProfile = rp
	}

	if policy.AlwaysOnDefault != nil && (enforced["always_on"] || policy.ForceApply || curBaseRev == 0) {
		nextAlwaysOn = *policy.AlwaysOnDefault
	}
	if policy.KillswitchDefault != nil && (enforced["killswitch"] || policy.ForceApply || curBaseRev == 0) {
		nextKS = *policy.KillswitchDefault
	}
	if policy.BlockIPv6Default != nil && (enforced["block_ipv6"] || policy.ForceApply || curBaseRev == 0) {
		nextV6 = *policy.BlockIPv6Default
	}
	if policy.ManageDNSDefault != nil && (enforced["manage_dns"] || policy.ForceApply || curBaseRev == 0) {
		nextManageDNS = *policy.ManageDNSDefault
	}

	if policy.ForceApply {
		auto := netip.Addr{}
		ecUpdate.ManualExit = &auto
		ecUpdate.ActiveExit = &auto
	}

	if _, err := ec.configureWithGen(ecUpdate); err != nil {
		return err
	}
	newSnap := ec.Snapshot(time.Now())
	if newSnap.DefaultAction == "exit" && !newSnap.ActiveExit.IsValid() {
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return errors.New("cannot enable VPN without at least one exit node")
	}
	if newSnap.DefaultAction == "direct" && exitClientDirectMode(ec) == "" {
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return errors.New("cannot set default_action to \"direct\" without exit_client.direct_mode configured")
	}
	if newSnap.DefaultAction == "direct" && nextManageDNS && len(newSnap.Exits) == 0 {
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return errors.New("cannot enable manage_dns under default_action \"direct\" without at least one exit node")
	}

	prevPinnedDNS := desiredPinnedDNSIPs(prevSnap.DefaultAction, prevManageDNSInitial, prevDNSInitial)
	ec.SetPinnedViaIPs(desiredPinnedDNSIPs(newSnap.DefaultAction, nextManageDNS, nextDNS))
	newSnap = ec.Snapshot(time.Now())

	applyReq := p.buildOSApplyRequest(newSnap, nextKS, nextV6, nextManageDNS, nextDNS, nextBypass)
	osPolicy := p.buildOSRoutePolicy(ec, newSnap, nextV6, nextManageDNS, nextDNS)
	if err := p.applyOSWithPolicy(applyReq, osPolicy); err != nil {
		p.mu.Lock()
		if !errors.Is(err, errNoPhysicalGateway) || !p.osActive {
			p.pendingNetReapply = prevPendingNetReapply
		}
		p.mu.Unlock()
		ec.SetPinnedViaIPs(prevPinnedDNS)
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return fmt.Errorf("OS apply failed (rolled back): %w", err)
	}
	p.lastAppliedExitGen = newSnap.Gen

	p.mu.Lock()
	prevAlwaysOn := p.alwaysOn
	prevKS := p.killswitch
	prevV6 := p.blockIPv6
	prevManageDNS := p.manageDNS
	prevDNS := p.dnsServers
	prevBypass := p.bypassCIDRs
	prevBaseRev := p.basePolicyRev
	prevRoutingProfile := p.routingProfile
	p.alwaysOn = nextAlwaysOn
	p.killswitch = nextKS
	p.blockIPv6 = nextV6
	p.manageDNS = nextManageDNS
	p.dnsServers = nextDNS
	p.bypassCIDRs = nextBypass
	p.routingProfile = nextRoutingProfile
	if policy.PolicyRev > 0 {
		p.basePolicyRev = policy.PolicyRev
	}
	p.mu.Unlock()

	if err := p.persistDesiredStateLocked(ec); err != nil {
		if nextAlwaysOn || prevAlwaysOn {
			p.mu.Lock()
			p.alwaysOn = prevAlwaysOn
			p.killswitch = prevKS
			p.blockIPv6 = prevV6
			p.manageDNS = prevManageDNS
			p.dnsServers = prevDNS
			p.bypassCIDRs = prevBypass
			p.basePolicyRev = prevBaseRev
			p.routingProfile = prevRoutingProfile
			p.mu.Unlock()
			ec.SetPinnedViaIPs(prevPinnedDNS)
			if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
				p.lastAppliedExitGen = rolledGen
			}
			rbPolicy := p.buildOSRoutePolicy(ec, prevSnap, prevV6, prevManageDNS, prevDNS)
			if osErr := p.applyOSWithPolicy(p.buildOSApplyRequest(prevSnap, prevKS, prevV6, prevManageDNS, prevDNS, prevBypass), rbPolicy); osErr != nil {
				p.mu.Lock()
				if !errors.Is(osErr, errNoPhysicalGateway) || !p.osActive {
					p.pendingNetReapply = prevPendingNetReapply
				}
				p.mu.Unlock()
			}
			return fmt.Errorf("failed to persist Always-On desired state: %w", err)
		}
		p.l.Warn("Failed to persist vpn_panel desired state after RuntimePolicy apply", "error", err)
	}

	st := p.buildState(time.Now())
	p.logStateMutation("apply_runtime_policy", st)
	return nil
}

// RuntimeTelemetry returns compact live policy/VPN telemetry for control-plane sync acks.
func (p *vpnPanel) RuntimeTelemetry() (policyRev uint64, vpnEnabled bool, activeExit string, defaultAction string, killswitch bool) {
	if p == nil {
		return 0, false, "", "", false
	}
	p.mu.Lock()
	policyRev = p.basePolicyRev
	killswitch = p.killswitch
	p.mu.Unlock()

	if ec := p.exitClient(); ec != nil {
		snap := ec.Snapshot(time.Now())
		defaultAction = snap.DefaultAction
		vpnEnabled = isDefaultActionActive(snap.DefaultAction) || snap.DefaultEnabled
		if snap.ActiveExit.IsValid() {
			activeExit = snap.ActiveExit.String()
		}
	}
	return policyRev, vpnEnabled, activeExit, defaultAction, killswitch
}

func (p *vpnPanel) serveSelectExit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req vpnPanelSelectExitRequest
	if err := decodePanelJSON(w, r, &req); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	raw := strings.TrimSpace(req.Exit)
	if raw == "" {
		raw = strings.TrimSpace(req.ActiveExit)
	}
	if raw == "" {
		st, code, err := p.clearManualExitWithStatus()
		if err != nil {
			writePanelError(w, r, code, err.Error())
			return
		}
		writePanelJSON(w, http.StatusOK, st)
		return
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid exit IP %q", raw))
		return
	}
	st, code, err := p.selectExitWithStatus(ip.Unmap())
	if err != nil {
		writePanelError(w, r, code, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, st)
}

func (p *vpnPanel) clearManualExitWithStatus() (vpnPanelState, int, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, http.StatusServiceUnavailable, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	auto := netip.Addr{}
	gen, err := ec.configureWithGen(ExitClientUpdate{
		ManualExit: &auto,
		ActiveExit: &auto,
	})
	if err != nil {
		return vpnPanelState{}, http.StatusBadRequest, err
	}
	if p.lastAppliedExitGen > 0 {
		p.lastAppliedExitGen = gen
	}
	if err := p.persistDesiredStateLocked(ec); err != nil {
		p.l.Warn("Failed to persist vpn_panel desired state after exit clear", "error", err)
	}
	st := p.buildState(time.Now())
	p.logStateMutation("select_exit_auto", st)
	return st, http.StatusOK, nil
}

func (p *vpnPanel) SelectExit(ip netip.Addr) (vpnPanelState, error) {
	st, _, err := p.selectExitWithStatus(ip)
	return st, err
}

func (p *vpnPanel) selectExitWithStatus(ip netip.Addr) (vpnPanelState, int, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, http.StatusServiceUnavailable, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	if err := ec.SelectActiveExit(ip); err != nil {
		return vpnPanelState{}, http.StatusBadRequest, err
	}
	st := p.buildState(time.Now())
	if p.lastAppliedExitGen > 0 {
		p.lastAppliedExitGen = ec.Snapshot(time.Now()).Gen
	}
	if err := p.persistDesiredStateLocked(ec); err != nil {
		p.l.Warn("Failed to persist vpn_panel desired state after exit select", "error", err)
	}
	p.logStateMutation("select_exit", st)
	return st, http.StatusOK, nil
}

func (p *vpnPanel) serveBlockExit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req vpnPanelBlockExitRequest
	if err := decodePanelJSON(w, r, &req); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	raw := strings.TrimSpace(req.Exit)
	if raw == "" {
		raw = strings.TrimSpace(req.IP)
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid exit IP %q", raw))
		return
	}
	st, code, err := p.blockExitWithStatus(ip.Unmap(), req.Blocked)
	if err != nil {
		writePanelError(w, r, code, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, st)
}

func (p *vpnPanel) BlockExit(ip netip.Addr) (vpnPanelState, error) {
	st, _, err := p.blockExitWithStatus(ip, true)
	return st, err
}

func (p *vpnPanel) UnblockExit(ip netip.Addr) (vpnPanelState, error) {
	st, _, err := p.blockExitWithStatus(ip, false)
	return st, err
}

func (p *vpnPanel) blockExitWithStatus(ip netip.Addr, blocked bool) (vpnPanelState, int, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, http.StatusServiceUnavailable, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	prevSnap := ec.Snapshot(time.Now())
	var (
		newSnap ExitClientSnapshot
		err     error
	)
	if blocked {
		newSnap, err = ec.BlockExit(ip)
	} else {
		newSnap, err = ec.UnblockExit(ip)
	}
	if err != nil {
		return vpnPanelState{}, http.StatusBadRequest, err
	}

	p.mu.Lock()
	osActive := !p.closed && (p.osActive || p.pendingNetReapply)
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	dns, bypass := slices.Clone(p.dnsServers), slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	if osActive && newSnap.ActiveExit != prevSnap.ActiveExit {
		applyReq := p.buildOSApplyRequest(newSnap, ks, v6, mdns, dns, bypass)
		policy := p.buildOSRoutePolicy(ec, newSnap, v6, mdns, dns)
		if osErr := p.applyOSWithPolicy(applyReq, policy); osErr != nil {
			p.mu.Lock()
			p.pendingNetReapply = true
			p.mu.Unlock()
			p.l.Warn("Failed to refresh vpn_panel OS routes/PF after exit block change", "error", osErr)
		} else {
			p.lastAppliedExitGen = newSnap.Gen
		}
	} else if p.lastAppliedExitGen > 0 {
		p.lastAppliedExitGen = newSnap.Gen
	}

	if err := p.persistDesiredStateLocked(ec); err != nil {
		p.l.Warn("Failed to persist vpn_panel desired state after exit block change", "error", err)
	}
	st := p.buildState(time.Now())
	action := "unblock_exit"
	if blocked {
		action = "block_exit"
	}
	p.logStateMutation(action, st)
	return st, http.StatusOK, nil
}

func (p *vpnPanel) serveExitExplain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rawIP := strings.TrimSpace(r.URL.Query().Get("ip"))
	if rawIP == "" {
		writePanelError(w, r, http.StatusBadRequest, "missing ip query parameter")
		return
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid ip %q", rawIP))
		return
	}
	addr = addr.Unmap()

	ec := p.exitClient()
	if ec == nil {
		writePanelError(w, r, http.StatusServiceUnavailable, "exit_client is unavailable")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}

	var selfContains, meshContains func(netip.Addr) bool
	var specificUnsafe func(netip.Addr) []netip.Addr
	if p.ctrl != nil && p.ctrl.f != nil {
		f := p.ctrl.f
		if f.myVpnAddrsTable != nil {
			tbl := f.myVpnAddrsTable
			selfContains = func(ip netip.Addr) bool {
				return tbl.Contains(ip)
			}
		} else if len(f.myVpnAddrs) > 0 {
			addrs := slices.Clone(f.myVpnAddrs)
			selfContains = func(ip netip.Addr) bool {
				return slices.Contains(addrs, ip)
			}
		}
		if f.myVpnNetworksTable != nil {
			netTbl := f.myVpnNetworksTable
			meshContains = func(ip netip.Addr) bool {
				return netTbl.Contains(ip)
			}
		} else if len(f.myVpnNetworks) > 0 {
			nets := slices.Clone(f.myVpnNetworks)
			meshContains = func(ip netip.Addr) bool {
				for _, pfx := range nets {
					if pfx.Contains(ip) {
						return true
					}
				}
				return false
			}
		}
		if f.inside != nil {
			if srp, ok := f.inside.(overlay.SpecificRoutesProvider); ok {
				specificUnsafe = func(ip netip.Addr) []netip.Addr {
					gws := srp.SpecificRoutesFor(ip)
					if len(gws) == 0 {
						return nil
					}
					out := make([]netip.Addr, 0, len(gws))
					for _, gw := range gws {
						if gw.Addr().IsValid() {
							out = append(out, gw.Addr())
						}
					}
					return out
				}
			}
		}
	}

	res := ec.RouteExplain(addr, selfContains, meshContains, specificUnsafe)
	writePanelJSON(w, http.StatusOK, res)
}

func (p *vpnPanel) selectExit(exitIP string) error {
	raw := strings.TrimSpace(exitIP)
	if raw == "" {
		ec := p.exitClient()
		if ec == nil {
			return errors.New("exit_client is unavailable")
		}
		p.applyMu.Lock()
		defer p.applyMu.Unlock()

		auto := netip.Addr{}
		gen, err := ec.configureWithGen(ExitClientUpdate{ActiveExit: &auto})
		if err != nil {
			return err
		}
		if p.lastAppliedExitGen > 0 {
			p.lastAppliedExitGen = gen
		}
		if err := p.persistDesiredStateLocked(ec); err != nil {
			p.l.Warn("Failed to persist vpn_panel desired state after exit clear", "error", err)
		}
		st := p.buildState(time.Now())
		p.logStateMutation("select_exit", st)
		return nil
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return err
	}
	_, _, err = p.selectExitWithStatus(ip.Unmap())
	return err
}

func (p *vpnPanel) serveSplitUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req vpnPanelSplitRequest
	if err := decodePanelJSON(w, r, &req); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	routes, err := parseSplitRouteInputs(req.SplitRoutes)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	st, code, err := p.applySplitRoutesWithStatus(routes)
	if err != nil {
		writePanelError(w, r, code, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, st)
}

func (p *vpnPanel) UpsertSplitRoute(rule ExitSplitRoute) (vpnPanelState, bool, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, false, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	routes, updated := upsertSplitRouteList(ec.Snapshot(time.Now()).SplitRoutes, rule)
	if _, err := p.applySplitRoutesLocked(ec, routes); err != nil {
		return vpnPanelState{}, false, err
	}
	st := p.buildState(time.Now())
	p.logStateMutation("upsert_split_route", st)
	return st, updated, nil
}

func (p *vpnPanel) DeleteSplitRoute(cidr netip.Prefix) (vpnPanelState, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	routes, found := deleteSplitRouteList(ec.Snapshot(time.Now()).SplitRoutes, cidr)
	if !found {
		return vpnPanelState{}, fmt.Errorf("split route %s not found", cidr.Masked())
	}
	if _, err := p.applySplitRoutesLocked(ec, routes); err != nil {
		return vpnPanelState{}, err
	}
	st := p.buildState(time.Now())
	p.logStateMutation("delete_split_route", st)
	return st, nil
}

func (p *vpnPanel) applySplitRoutesWithStatus(routes []ExitSplitRoute) (vpnPanelState, int, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, http.StatusServiceUnavailable, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	code, err := p.applySplitRoutesLocked(ec, routes)
	if err != nil {
		return vpnPanelState{}, code, err
	}
	st := p.buildState(time.Now())
	p.logStateMutation("set_split_routes", st)
	return st, http.StatusOK, nil
}

func (p *vpnPanel) applySplitRoutesLocked(ec *exitClient, routes []ExitSplitRoute) (int, error) {
	prevSnap := ec.Snapshot(time.Now())
	if _, err := ec.configureWithGen(ExitClientUpdate{SplitRoutes: &routes}); err != nil {
		return http.StatusBadRequest, err
	}

	p.mu.Lock()
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	dns, bypass := slices.Clone(p.dnsServers), slices.Clone(p.bypassCIDRs)
	prevPendingNetReapply := p.pendingNetReapply
	p.mu.Unlock()

	newSnap := ec.Snapshot(time.Now())
	applyReq := p.buildOSApplyRequest(newSnap, ks, v6, mdns, dns, bypass)
	policy := p.buildOSRoutePolicy(ec, newSnap, v6, mdns, dns)
	if err := p.applyOSWithPolicy(applyReq, policy); err != nil {
		p.mu.Lock()
		if !errors.Is(err, errNoPhysicalGateway) || !p.osActive {
			p.pendingNetReapply = prevPendingNetReapply
		}
		p.mu.Unlock()
		if rolledGen, rbErr := ec.configureWithGen(rollbackUpdateFromSnapshot(prevSnap)); rbErr == nil {
			p.lastAppliedExitGen = rolledGen
		}
		return http.StatusInternalServerError, fmt.Errorf("OS route update failed (rolled back): %w", err)
	}
	p.lastAppliedExitGen = newSnap.Gen
	if err := p.persistDesiredStateLocked(ec); err != nil {
		p.l.Warn("Failed to persist vpn_panel desired state after split update", "error", err)
	}
	return http.StatusOK, nil
}

func upsertSplitRouteList(cur []ExitSplitRoute, rule ExitSplitRoute) ([]ExitSplitRoute, bool) {
	norm := rule.CIDR.Masked()
	rule.CIDR = norm
	out := slices.Clone(cur)
	for i := range out {
		if out[i].CIDR.Masked() == norm {
			out[i] = rule
			return out, true
		}
	}
	return append(out, rule), false
}

func deleteSplitRouteList(cur []ExitSplitRoute, cidr netip.Prefix) ([]ExitSplitRoute, bool) {
	norm := cidr.Masked()
	out := make([]ExitSplitRoute, 0, len(cur))
	found := false
	for _, r := range cur {
		if r.CIDR.Masked() == norm {
			found = true
			continue
		}
		out = append(out, r)
	}
	return out, found
}

func (p *vpnPanel) CheckExternalIP(ctx context.Context) vpnExternalIPResult {
	probeCtx, cancel := context.WithTimeout(ctx, externalIPTimeout)
	defer cancel()
	if p != nil && p.driver != nil {
		return p.driver.CheckExternalIP(probeCtx)
	}
	return checkExternalIP(probeCtx, defaultExternalIPEndpoints)
}

func (p *vpnPanel) serveExternalIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writePanelJSON(w, http.StatusOK, p.CheckExternalIP(r.Context()))
}

// SetExitLoadRunner configures the callback used by POST /api/load-test.
func (p *vpnPanel) SetExitLoadRunner(fn func(ctx context.Context, body []byte) ([]byte, error)) {
	if p == nil {
		return
	}
	if fn == nil {
		p.exitLoadRunner.Store(nil)
		return
	}
	p.exitLoadRunner.Store(&exitLoadRunnerHolder{fn: fn})
}

func (p *vpnPanel) loadRunner() func(ctx context.Context, body []byte) ([]byte, error) {
	if p == nil {
		return nil
	}
	if h := p.exitLoadRunner.Load(); h != nil && h.fn != nil {
		return h.fn
	}
	if p.ctrl != nil {
		if h := p.ctrl.exitLoadRunner.Load(); h != nil && h.fn != nil {
			return h.fn
		}
	}
	return nil
}

func (p *vpnPanel) serveLoadTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	fn := p.loadRunner()
	if fn == nil {
		writePanelError(w, r, http.StatusServiceUnavailable, "exit load test runner is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVpnPanelBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("failed to read request body: %v", err))
		return
	}
	out, err := fn(r.Context(), body)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (p *vpnPanel) phoneRegistryIfce() (*Interface, *PhoneRegistry) {
	if p == nil || p.ctrl == nil || p.ctrl.f == nil || p.ctrl.f.phoneRegistry == nil {
		return nil, nil
	}
	return p.ctrl.f, p.ctrl.f.phoneRegistry
}

func (p *vpnPanel) selfName() string {
	if p == nil || p.ctrl == nil || p.ctrl.f == nil || len(p.ctrl.f.myVpnAddrs) == 0 {
		return ""
	}
	return p.ctrl.certNameFor(p.ctrl.f.myVpnAddrs[0])
}

func (p *vpnPanel) phonePoolCIDR(ifce *Interface) string {
	if ifce == nil || ifce.phoneRegistry == nil {
		return ""
	}
	cfg := ifce.phoneRegistry.Config()
	if ifce.phoneIssuer != nil {
		if pool, err := ifce.phoneIssuer.PoolCIDR(cfg); err == nil && pool.IsValid() {
			return pool.String()
		}
	}
	if cfg.PoolCIDR.IsValid() {
		return cfg.PoolCIDR.Masked().String()
	}
	return ""
}

func (p *vpnPanel) buildPhoneSummary() *vpnPanelPhoneSummary {
	ifce, reg := p.phoneRegistryIfce()
	if reg == nil {
		return &vpnPanelPhoneSummary{Enabled: false}
	}
	phones := reg.ListPhones()
	activeCount := 0
	for _, ph := range phones {
		if ph.Active {
			activeCount++
		}
	}
	return &vpnPanelPhoneSummary{
		Enabled:     true,
		CanIssue:    ifce.phoneIssuer != nil,
		ActiveCount: activeCount,
		TotalCount:  len(phones),
		PoolCIDR:    p.phonePoolCIDR(ifce),
	}
}

func (p *vpnPanel) servePhonesList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ifce, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		return
	}
	nowNs := time.Now().UnixNano()
	prev := p.lastPhoneSyncReq.Load()
	if prev == 0 || nowNs-prev > int64(phoneSyncPollThrottle) {
		if p.lastPhoneSyncReq.CompareAndSwap(prev, nowNs) {
			go reg.RequestSync()
		}
	}
	phones := reg.ListPhones()
	if phones == nil {
		phones = []PhoneView{}
	}
	writePanelJSON(w, http.StatusOK, vpnPanelPhonesResponse{
		Enabled:         true,
		CanIssue:        ifce.phoneIssuer != nil,
		PoolCIDR:        p.phonePoolCIDR(ifce),
		RevokeAllBefore: reg.RevokeAllBefore(),
		Phones:          phones,
	})
}

func (p *vpnPanel) servePhonesIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ifce, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	if ifce.phoneIssuer == nil {
		writePanelError(w, r, http.StatusBadRequest, "phone issuer is not configured on this node")
		return
	}
	var req vpnPanelPhoneIssueRequest
	if err := decodePanelJSONLimit(w, r, &req, maxPhonePanelBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var ttl time.Duration
	if req.TTLHours > 0 {
		hours := req.TTLHours
		if hours > maxPhoneIssueTTLHours {
			hours = maxPhoneIssueTTLHours
		}
		ttl = time.Duration(hours) * time.Hour
	}
	issued, err := ifce.phoneIssuer.IssuePhone(ifce, req.Name, ttl)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrPhonePoolExhausted) {
			code = http.StatusConflict
		}
		writePanelError(w, r, code, err.Error())
		return
	}
	p.l.Info("phone_vpn certificate issued",
		"name", issued.Record.Name,
		"ip", issued.Record.IP,
		"fingerprint", issued.Record.Fingerprint,
	)
	w.Header().Set("Cache-Control", "no-store")
	writePanelJSON(w, http.StatusOK, issued)
}

func (p *vpnPanel) servePhonesReissue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ifce, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	if ifce.phoneIssuer == nil {
		writePanelError(w, r, http.StatusBadRequest, "phone issuer is not configured on this node")
		return
	}
	var req vpnPanelPhoneReissueRequest
	if err := decodePanelJSONLimit(w, r, &req, maxPhonePanelBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Fingerprint) == "" {
		writePanelError(w, r, http.StatusBadRequest, "fingerprint is required")
		return
	}
	hours := req.TTLHours
	if hours <= 0 {
		hours = req.TTLHoursSnake
	}
	var ttl time.Duration
	if hours > 0 {
		if hours > maxPhoneIssueTTLHours {
			hours = maxPhoneIssueTTLHours
		}
		ttl = time.Duration(hours) * time.Hour
	}
	by := p.selfName()
	issued, err := ifce.phoneIssuer.ReissuePhone(ifce, req.Fingerprint, ttl, by)
	if err != nil {
		code := http.StatusBadRequest
		switch {
		case errors.Is(err, ErrPhoneNotFound):
			code = http.StatusNotFound
		case errors.Is(err, ErrPhoneRevoked), errors.Is(err, ErrPhoneExpired), errors.Is(err, ErrPhoneIPConflict):
			code = http.StatusConflict
		}
		writePanelError(w, r, code, err.Error())
		return
	}
	p.l.Info("phone_vpn certificate reissued",
		"name", issued.Record.Name,
		"ip", issued.Record.IP,
		"oldFingerprint", normalizePhoneFingerprint(req.Fingerprint),
		"fingerprint", issued.Record.Fingerprint,
	)
	w.Header().Set("Cache-Control", "no-store")
	writePanelJSON(w, http.StatusOK, issued)
}

func (p *vpnPanel) servePhonesRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusServiceUnavailable, "phone_vpn not enabled")
		return
	}
	var req vpnPanelPhoneRenameRequest
	if err := decodePanelJSONLimit(w, r, &req, maxPhonePanelBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	rec, err := reg.RenamePhone(req.Fingerprint, req.Name)
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrPhoneNotFound):
			code = http.StatusNotFound
		case errors.Is(err, ErrPhoneRevoked):
			code = http.StatusConflict
		case errors.Is(err, ErrInvalidPhoneRecord):
			code = http.StatusBadRequest
		}
		writePanelError(w, r, code, err.Error())
		return
	}
	p.l.Info("phone_vpn certificate renamed",
		"name", rec.Name,
		"ip", rec.IP,
		"fingerprint", rec.Fingerprint,
	)
	writePanelJSON(w, http.StatusOK, vpnPanelPhoneRenameResponse{
		OK:    true,
		Phone: rec,
	})
}

func (p *vpnPanel) servePhonesRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	var req vpnPanelPhoneRevokeRequest
	if err := decodePanelJSONLimit(w, r, &req, maxPhonePanelBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	by := p.selfName()
	var err error
	switch req.Scope {
	case phoneRevScopePhone:
		if strings.TrimSpace(req.Target) == "" {
			writePanelError(w, r, http.StatusBadRequest, "target phone fingerprint is required")
			return
		}
		err = reg.RevokePhone(req.Target, by)
	case phoneRevScopeIssuer:
		if strings.TrimSpace(req.Target) == "" {
			writePanelError(w, r, http.StatusBadRequest, "target issuer fingerprint is required")
			return
		}
		err = reg.RevokeIssuer(req.Target, by)
	case phoneRevScopeAll:
		err = reg.RevokeAll(by)
	default:
		writePanelError(w, r, http.StatusBadRequest, "invalid revoke scope")
		return
	}
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, ErrInvalidPhoneRecord) {
			code = http.StatusBadRequest
		}
		writePanelError(w, r, code, err.Error())
		return
	}
	p.l.Info("phone_vpn revocation applied",
		"scope", req.Scope,
		"by", by,
	)
	phones := reg.ListPhones()
	if phones == nil {
		phones = []PhoneView{}
	}
	writePanelJSON(w, http.StatusOK, vpnPanelPhoneRevokeResponse{
		OK:              true,
		RevokeAllBefore: reg.RevokeAllBefore(),
		Phones:          phones,
	})
}

func (p *vpnPanel) servePhonesSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	nowNs := time.Now().UnixNano()
	prev := p.lastPhoneSyncReq.Load()
	if prev == 0 || nowNs-prev >= int64(phoneSyncManualThrottle) {
		if p.lastPhoneSyncReq.CompareAndSwap(prev, nowNs) {
			go reg.RequestSync()
		}
	}
	writePanelJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func allLoopbackAddrs(addrs []netip.Addr) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, ip := range addrs {
		if !ip.IsValid() || !ip.IsLoopback() {
			return false
		}
	}
	return true
}

func isMeshDNSEnabled(c *config.C) bool {
	if c == nil || !c.IsSet("mesh_dns") {
		return false
	}
	enabled, err := parseExitNatBool(c, "mesh_dns.enabled", false)
	return err == nil && enabled
}

func (p *vpnPanel) isMeshDNSReady() bool {
	return p != nil && p.ctrl != nil && p.ctrl.meshDNSReady != nil && p.ctrl.meshDNSReady()
}

func (p *vpnPanel) sanitizeLoopbackDNSRequest(req vpnOSApplyRequest) vpnOSApplyRequest {
	if !req.ManageDNS || !allLoopbackAddrs(req.DNSServers) || !isMeshDNSEnabled(p.c) {
		return req
	}
	if p.isMeshDNSReady() {
		return req
	}
	if p.l != nil {
		p.l.Error("Refusing to apply loopback-only DNS to OS because mesh_dns is enabled but failed to bind; keeping existing OS DNS to prevent blackout",
			"dnsServers", addrsToStrings(req.DNSServers),
		)
	}
	req.ManageDNS = false
	req.DNSServers = nil
	return req
}

func (p *vpnPanel) applyOS(req vpnOSApplyRequest) error {
	return p.applyOSWithPolicy(req, vpnOSRoutePolicy{})
}

func (p *vpnPanel) applyOSWithPolicy(req vpnOSApplyRequest, policy vpnOSRoutePolicy) error {
	req = p.sanitizeLoopbackDNSRequest(req)
	if p.driver == nil {
		p.mu.Lock()
		p.osActive = !req.isEmpty()
		if !p.osActive {
			p.pendingNetReapply = false
		}
		p.mu.Unlock()
		return nil
	}
	if req.isEmpty() {
		err := p.driver.Restore()
		if err == nil {
			p.mu.Lock()
			p.osActive = false
			p.lastAppliedGW = ""
			p.lastAppliedIface = ""
			p.pendingNetReapply = false
			p.mu.Unlock()
		}
		return err
	}
	var err error
	if pd, ok := p.driver.(vpnOSRoutePolicyDriver); ok {
		err = pd.ApplyWithPolicy(req, policy)
	} else {
		err = p.driver.Apply(req)
	}
	if err != nil {
		if errors.Is(err, errNoPhysicalGateway) {
			p.mu.Lock()
			p.pendingNetReapply = true
			p.mu.Unlock()
		}
		return err
	}
	st := p.driver.Status()
	p.mu.Lock()
	p.osActive = true
	p.lastAppliedGW = st.ActiveGW
	p.lastAppliedIface = st.ActiveIface
	p.pendingNetReapply = false
	p.mu.Unlock()
	return nil
}

func desiredPinnedDNSIPs(defaultAction string, manageDNS bool, dns []netip.Addr) []netip.Addr {
	if defaultAction != "direct" || !manageDNS || len(dns) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(dns))
	for _, ip := range dns {
		if !ip.IsValid() || ip.IsLoopback() {
			continue
		}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *vpnPanel) syncDynamicDirectPF() {
	if p == nil || p.driver == nil {
		return
	}
	syncer, ok := p.driver.(vpnOSDirectDynamicSyncer)
	if !ok {
		return
	}
	ec := p.exitClient()
	if ec == nil {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return
	}
	if err := syncer.SyncDirectDynamic(ec.DynamicDirectPrefixes()); err != nil {
		p.l.Warn("Failed to sync PF direct_dynamic table", "error", err)
	}
}

func collectMeshDNSDirectUpstreamIPs(c *config.C) []netip.Addr {
	if c == nil || !c.IsSet("mesh_dns") {
		return nil
	}
	enabled, err := parseExitNatBool(c, "mesh_dns.enabled", false)
	if err != nil || !enabled {
		return nil
	}
	var rawUpstreams []string
	if c.IsSet("mesh_dns.direct_upstreams") {
		if du, duErr := c.GetStringSliceStrict("mesh_dns.direct_upstreams"); duErr == nil && len(du) > 0 {
			rawUpstreams = du
		}
	}
	if len(rawUpstreams) == 0 {
		if c.IsSet("mesh_dns.upstreams") {
			if u, uErr := c.GetStringSliceStrict("mesh_dns.upstreams"); uErr == nil {
				rawUpstreams = u
			}
		} else {
			rawUpstreams = defaultMeshDNSUpstreams
		}
	}
	if len(rawUpstreams) == 0 {
		return nil
	}
	seen := make(map[netip.Addr]struct{}, len(rawUpstreams))
	out := make([]netip.Addr, 0, len(rawUpstreams))
	for _, raw := range rawUpstreams {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var ip netip.Addr
		if ap, apErr := netip.ParseAddrPort(s); apErr == nil {
			ip = ap.Addr()
		} else if addr, addrErr := netip.ParseAddr(s); addrErr == nil {
			ip = addr
		} else {
			continue
		}
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.Zone() != "" {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

func (p *vpnPanel) buildOSRoutePolicy(ec *exitClient, snap ExitClientSnapshot, v6, manageDNS bool, dns []netip.Addr) vpnOSRoutePolicy {
	return collectExitClientPFRoutePolicy(ec, snap, manageDNS, dns, !v6)
}

func (p *vpnPanel) buildOSApplyRequest(snap ExitClientSnapshot, ks, v6, manageDNS bool, dns []netip.Addr, bypass []netip.Prefix) vpnOSApplyRequest {
	var splitTunnel, splitDirect []netip.Prefix
	for _, r := range snap.SplitRoutes {
		if r.Direct {
			splitDirect = append(splitDirect, r.CIDR)
		} else {
			splitTunnel = append(splitTunnel, r.CIDR)
		}
	}
	return vpnOSApplyRequest{
		TunDev:             p.tunDevName(),
		DefaultViaTunnel:   isDefaultActionActive(snap.DefaultAction),
		Killswitch:         ks,
		BlockIPv6:          v6,
		ManageDNS:          manageDNS,
		DNSServers:         slices.Clone(dns),
		DirectDNSUpstreams: collectMeshDNSDirectUpstreamIPs(p.c),
		BypassCIDRs:        slices.Clone(bypass),
		UnderlayPeers:      collectUnderlayPrefixesWithConfig(p.ctrl, p.c, !v6),
		SplitTunnelCIDRs:   splitTunnel,
		SplitDirectCIDRs:   splitDirect,
	}
}

func (p *vpnPanel) buildState(now time.Time) vpnPanelState {
	p.mu.Lock()
	alwaysOn, ks, v6, mdns := p.alwaysOn, p.killswitch, p.blockIPv6, p.manageDNS
	dnsStrs := addrsToStrings(p.dnsServers)
	bypassCopy := slices.Clone(p.bypassCIDRs)
	policyRev, routingProfile := p.basePolicyRev, p.routingProfile
	p.mu.Unlock()

	var snap ExitClientSnapshot
	var loadedMap map[string]bool
	if ec := p.exitClient(); ec != nil {
		snap = ec.Snapshot(now)
		loadedMap = exitClientRouteSetLoadedMap(ec)
	}
	directPeers, relayedPeers, summary := p.buildPeerViews()
	osSt := vpnOSStatus{AppliedDNS: []string{}}
	if p.driver != nil {
		osSt = p.driver.Status()
		if osSt.AppliedDNS == nil {
			osSt.AppliedDNS = []string{}
		}
	}

	st := vpnPanelState{
		TunDev:             p.tunDevName(),
		Uplinks:            p.buildUplinks(),
		Lighthouses:        p.buildLighthouses(),
		PeerSummary:        summary,
		OSStatus:           osSt,
		ExitClient:         panelExitClientWithLoaded(snap, loadedMap),
		AlwaysOn:           alwaysOn,
		Killswitch:         ks,
		BlockIPv6:          v6,
		ManageDNS:          mdns,
		DNSServers:         dnsStrs,
		BypassCIDRs:        prefixesToStrings(bypassCopy),
		PolicyRev:          policyRev,
		RoutingProfile:     routingProfile,
		SplitRoutes:        nonNilSplitRoutes(snap.SplitRoutes),
		DirectPeers:        directPeers,
		RelayedPeers:       relayedPeers,
		DirectBypassRoutes: p.buildDirectBypassRoutes(bypassCopy, snap.SplitRoutes),
	}
	if p.ctrl != nil && p.ctrl.f != nil {
		if len(p.ctrl.f.myVpnAddrs) > 0 {
			st.Self = p.ctrl.f.myVpnAddrs[0].String()
			st.SelfName = p.selfName()
		}
		if p.ctrl.f.exitNat != nil {
			st.LocalExitNat = p.ctrl.f.exitNat.Status()
		}
		st.PhoneVpn = p.buildPhoneSummary()
	}
	return st
}

func (p *vpnPanel) buildUplinks() []statusUplink {
	if p.ctrl == nil || p.ctrl.f == nil {
		return []statusUplink{}
	}
	ups := p.ctrl.ListUplinks()
	if p.c != nil {
		if globalMark := p.c.GetInt("listen.so_mark", 0); globalMark != 0 {
			for i := range ups {
				if ups[i].Mark == 0 {
					ups[i].Mark = globalMark
				}
			}
		}
	}
	out := statusUplinksOf(ups)
	if out == nil {
		return []statusUplink{}
	}
	return out
}

func (p *vpnPanel) buildLighthouses() []ControlLighthouse {
	if p.ctrl == nil || p.ctrl.f == nil {
		return []ControlLighthouse{}
	}
	lhs := p.ctrl.Lighthouses()
	if len(lhs) > 0 {
		return lhs
	}
	lh := p.ctrl.f.lightHouse
	if lh == nil {
		return []ControlLighthouse{}
	}
	cfgLHs := lh.GetLighthouses()
	out := make([]ControlLighthouse, 0, len(cfgLHs))
	for _, vpn := range cfgLHs {
		entry := ControlLighthouse{
			VpnAddr:   vpn,
			Source:    "config",
			State:     "active",
			LastSeenS: -1,
		}
		lh.RLock()
		rl := lh.addrMap[vpn]
		lh.RUnlock()
		if rl != nil {
			entry.Addrs = rl.CopyAddrs(nil)
		}
		out = append(out, entry)
	}
	return out
}

func (p *vpnPanel) buildPeerViews() (direct, relayed []vpnPanelPeerView, summary vpnPanelPeerSummary) {
	direct = []vpnPanelPeerView{}
	relayed = []vpnPanelPeerView{}
	if p.ctrl == nil || p.ctrl.f == nil || p.ctrl.f.hostMap == nil {
		return direct, relayed, summary
	}
	hosts := p.ctrl.ListHostmapHosts(false)
	for _, h := range hosts {
		summary.Total++
		rtt, loss, _ := statusPathsOf(h)
		if loss != nil && *loss > 0 {
			summary.Lossy++
		}
		bulkState := ""
		if h.Bulk != nil {
			bulkState = h.Bulk.State
			if bulkState == "cut" || bulkState == "fail" {
				summary.BulkCut++
			}
		}
		view := peerViewOf(h, rtt, loss, bulkState)
		if reg := p.ctrl.f.phoneRegistry; reg != nil {
			for _, addr := range h.VpnAddrs {
				if dn := reg.DisplayNameForIP(addr); dn != "" {
					view.Name = dn
					break
				}
			}
		}
		path := describePeerPath(h)
		if path == "direct" {
			summary.Direct++
			view.Uplink = uint32(h.CurrentUplink)
			direct = append(direct, view)
		} else if path != "unknown" {
			summary.Relayed++
			relayed = append(relayed, view)
		}
	}
	sortPeerViews(direct)
	sortPeerViews(relayed)
	return direct, relayed, summary
}

func peerViewOf(h ControlHostInfo, rtt, loss *float64, bulk string) vpnPanelPeerView {
	v := vpnPanelPeerView{
		RTTMs:   rtt,
		LossPct: loss,
		Bulk:    bulk,
	}
	if len(h.VpnAddrs) > 0 {
		v.VPNIP = h.VpnAddrs[0].String()
	}
	if h.Cert != nil {
		v.Name = trimOriginName(h.Cert.Name())
	}
	if h.CurrentRemote.IsValid() {
		v.Remote = h.CurrentRemote.String()
	}
	if h.PinnedRelay.IsValid() {
		v.Via = h.PinnedRelay.String()
		if h.PinnedChainNext.IsValid() {
			v.Chain = h.PinnedChainNext.String()
		}
	} else if len(h.CurrentRelaysToMe) > 0 {
		v.Via = h.CurrentRelaysToMe[0].String()
	}
	return v
}

func sortPeerViews(peers []vpnPanelPeerView) {
	slices.SortFunc(peers, func(a, b vpnPanelPeerView) int {
		return strings.Compare(a.VPNIP, b.VPNIP)
	})
}

func (p *vpnPanel) buildDirectBypassRoutes(bypass []netip.Prefix, split []ExitSplitRoute) []vpnPanelBypassRoute {
	out := make([]vpnPanelBypassRoute, 0, len(bypass)+len(split)+8)
	seen := make(map[string]struct{}, len(bypass)+len(split)+8)
	add := func(cidr, source, comment string) {
		key := source + "|" + cidr
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, vpnPanelBypassRoute{CIDR: cidr, Source: source, Comment: comment})
	}
	for _, b := range bypass {
		add(b.String(), "bypass", "bypass_cidrs")
	}
	for _, s := range split {
		if s.Direct {
			add(s.CIDR.String(), "split_direct", s.Comment)
		}
	}
	labels := p.underlayPeerLabels()
	for _, u := range collectUnderlayPrefixes(p.ctrl) {
		add(u.String(), "underlay_peer", labels[u.Addr()])
	}
	return out
}

func (p *vpnPanel) underlayPeerLabels() map[netip.Addr]string {
	labels := make(map[netip.Addr]string)
	if p.ctrl == nil || p.ctrl.f == nil {
		return labels
	}
	for _, lh := range p.buildLighthouses() {
		name := p.ctrl.certNameFor(lh.VpnAddr)
		tag := "lighthouse " + lh.VpnAddr.String()
		if name != "" {
			tag = name + " (lighthouse)"
		}
		for _, ap := range lh.Addrs {
			if ap.IsValid() {
				labels[ap.Addr().Unmap()] = tag
			}
		}
	}
	if p.ctrl.f.hostMap != nil {
		for _, h := range p.ctrl.ListHostmapHosts(false) {
			name := ""
			if h.Cert != nil {
				name = trimOriginName(h.Cert.Name())
			}
			if name == "" && len(h.VpnAddrs) > 0 {
				name = h.VpnAddrs[0].String()
			}
			if h.CurrentRemote.IsValid() {
				ip := h.CurrentRemote.Addr().Unmap()
				if _, exists := labels[ip]; !exists {
					labels[ip] = name
				}
			}
		}
	}
	return labels
}

func (p *vpnPanel) exitClient() *exitClient {
	if p.ctrl == nil || p.ctrl.f == nil {
		return nil
	}
	return p.ctrl.f.exitClient
}

func (p *vpnPanel) tunDevName() string {
	if p.ctrl != nil && p.ctrl.f != nil && p.ctrl.f.inside != nil {
		if name := p.ctrl.f.inside.Name(); name != "" {
			return name
		}
	}
	if p.c != nil {
		return p.c.GetString("tun.dev", "")
	}
	return ""
}

func buildExitClientUpdate(req vpnPanelUpdateRequest) (ExitClientUpdate, error) {
	defEnabled := req.DefaultEnabled
	if req.DefaultEnabledSnake != nil {
		if defEnabled != nil && *defEnabled != *req.DefaultEnabledSnake {
			return ExitClientUpdate{}, errors.New("conflicting defaultEnabled and default_enabled fields")
		}
		defEnabled = req.DefaultEnabledSnake
	}
	defAction := req.DefaultAction
	if req.DefaultActionSnake != nil {
		if defAction != nil && strings.TrimSpace(*defAction) != strings.TrimSpace(*req.DefaultActionSnake) {
			return ExitClientUpdate{}, errors.New("conflicting defaultAction and default_action fields")
		}
		defAction = req.DefaultActionSnake
	}
	if defEnabled != nil && defAction != nil {
		return ExitClientUpdate{}, errors.New("default_enabled and default_action are mutually exclusive")
	}

	u := ExitClientUpdate{
		DefaultEnabled: defEnabled,
		DefaultAction:  defAction,
		AutoFailover:   req.AutoFailover,
		AutoFailback:   req.AutoFailback,
	}
	if req.Exits != nil {
		exits := make([]netip.Addr, 0, len(*req.Exits))
		for i, raw := range *req.Exits {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				return ExitClientUpdate{}, fmt.Errorf("exits[%d] %q: %w", i, raw, err)
			}
			exits = append(exits, ip)
		}
		u.Exits = &exits
	}
	if req.BlockedExits != nil {
		blocked := make([]netip.Addr, 0, len(*req.BlockedExits))
		for i, raw := range *req.BlockedExits {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				return ExitClientUpdate{}, fmt.Errorf("blockedExits[%d] %q: %w", i, raw, err)
			}
			blocked = append(blocked, ip.Unmap())
		}
		u.LocalBlockedExits = &blocked
	}
	if req.ActiveExit != nil {
		raw := strings.TrimSpace(*req.ActiveExit)
		var ip netip.Addr
		if raw != "" {
			var err error
			ip, err = netip.ParseAddr(raw)
			if err != nil {
				return ExitClientUpdate{}, fmt.Errorf("activeExit %q: %w", raw, err)
			}
		}
		u.ActiveExit = &ip
	}
	return u, nil
}

func parseSplitRouteInputs(in []vpnPanelSplitRouteInput) ([]ExitSplitRoute, error) {
	out := make([]ExitSplitRoute, 0, len(in))
	for i, item := range in {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(item.CIDR))
		if err != nil {
			return nil, fmt.Errorf("splitRoutes[%d].cidr %q: %w", i, item.CIDR, err)
		}
		rule := ExitSplitRoute{
			CIDR:    pfx.Masked(),
			Direct:  item.Direct,
			Comment: strings.TrimSpace(item.Comment),
		}
		if rawVia := strings.TrimSpace(item.Via); rawVia != "" {
			ip, err := netip.ParseAddr(rawVia)
			if err != nil {
				return nil, fmt.Errorf("splitRoutes[%d].via %q: %w", i, rawVia, err)
			}
			rule.Via = ip.Unmap()
		}
		out = append(out, rule)
	}
	return out, nil
}

func rollbackUpdateFromSnapshot(s ExitClientSnapshot) ExitClientUpdate {
	act := s.DefaultAction
	if act == "" {
		if s.DefaultEnabled {
			act = "exit"
		} else {
			act = "drop"
		}
	}
	explicit := s.DefaultActionExplicit
	exits := slices.Clone(s.Exits)
	configBlocked := make([]netip.Addr, 0, len(s.ConfigBlockedExits))
	for _, raw := range s.ConfigBlockedExits {
		if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && ip.IsValid() {
			configBlocked = append(configBlocked, ip.Unmap())
		}
	}
	localBlocked := make([]netip.Addr, 0, len(s.LocalBlockedExits))
	for _, raw := range s.LocalBlockedExits {
		if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && ip.IsValid() {
			localBlocked = append(localBlocked, ip.Unmap())
		}
	}
	active := s.ActiveExit
	var manual netip.Addr
	if s.ManualExit != "" {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s.ManualExit)); err == nil && ip.IsValid() {
			manual = ip.Unmap()
		}
	}
	af := s.AutoFailover
	ab := s.AutoFailback
	fi := s.FailoverInterval
	ft := s.FailoverThreshold
	wi := s.StandbyWarmupInterval
	wc := s.StandbyWarmupCount
	sr := slices.Clone(s.SplitRoutes)
	// RouteSets intentionally remains nil so panel rollback never wipes YAML/synced route_sets.
	return ExitClientUpdate{
		DefaultAction:         &act,
		defaultActionExplicit: &explicit,
		Exits:                 &exits,
		BlockedExits:          &configBlocked,
		LocalBlockedExits:     &localBlocked,
		ActiveExit:            &active,
		ManualExit:            &manual,
		AutoFailover:          &af,
		AutoFailback:          &ab,
		FailoverInterval:      &fi,
		FailoverThreshold:     &ft,
		StandbyWarmupInterval: &wi,
		StandbyWarmupCount:    &wc,
		SplitRoutes:           &sr,
	}
}

func panelExitClientOf(snap ExitClientSnapshot) vpnPanelExitClient {
	return panelExitClientWithLoaded(snap, nil)
}

func panelExitClientWithLoaded(snap ExitClientSnapshot, loadedMap map[string]bool) vpnPanelExitClient {
	exits := addrsToStrings(snap.Exits)
	avail := snap.AvailableExits
	if avail == nil {
		avail = []ExitNodeView{}
	}
	defAction := snap.DefaultAction
	if defAction == "" {
		if snap.DefaultEnabled {
			defAction = "exit"
		} else {
			defAction = "drop"
		}
	}
	routeSets := make([]vpnPanelRouteSetSummary, 0, len(snap.RouteSets))
	for _, rs := range snap.RouteSets {
		routeSets = append(routeSets, vpnPanelRouteSetSummary{
			Name:     rs.Name,
			Type:     rs.Type,
			Action:   rs.Action,
			Loaded:   loadedMap[rs.Name],
			Optional: rs.Optional,
		})
	}
	ec := vpnPanelExitClient{
		DefaultEnabled:     snap.DefaultEnabled,
		DefaultAction:      defAction,
		ManualExit:         snap.ManualExit,
		Exits:              exits,
		BlockedExits:       slices.Clone(snap.BlockedExits),
		ConfigBlockedExits: slices.Clone(snap.ConfigBlockedExits),
		LocalBlockedExits:  slices.Clone(snap.LocalBlockedExits),
		AutoFailover:       snap.AutoFailover,
		AutoFailback:       snap.AutoFailback,
		LastSwitchReason:   snap.LastSwitchReason,
		AvailableExits:     avail,
		RouteSets:          routeSets,
		PendingSync:        snap.PendingSync,
		DirectSuppressed:   snap.DirectSuppressed,
		BlockingRouteSets:  nonNilStrings(snap.BlockingRouteSets),
	}
	if snap.ActiveExit.IsValid() {
		ec.ActiveExit = snap.ActiveExit.String()
	}
	if !snap.LastSwitchAt.IsZero() {
		ec.LastSwitchAt = snap.LastSwitchAt.UTC().Format(time.RFC3339)
	}
	return ec
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return slices.Clone(in)
}

func exitClientDirectMode(ec *exitClient) string {
	if ec == nil {
		return ""
	}
	ec.mu.Lock()
	mode := ec.cfg.DirectMode
	ec.mu.Unlock()
	return mode
}

func exitClientRouteSetLoadedMap(ec *exitClient) map[string]bool {
	if ec == nil {
		return nil
	}
	ec.mu.Lock()
	out := make(map[string]bool, len(ec.cachedRouteSets))
	for i := range ec.cachedRouteSets {
		out[ec.cachedRouteSets[i].name] = ec.cachedRouteSets[i].loaded
	}
	ec.mu.Unlock()
	return out
}

func nonNilSplitRoutes(in []ExitSplitRoute) []ExitSplitRoute {
	if in == nil {
		return []ExitSplitRoute{}
	}
	return in
}

func addrsToStrings(in []netip.Addr) []string {
	out := make([]string, len(in))
	for i, ip := range in {
		out[i] = ip.String()
	}
	return out
}

func prefixesToStrings(in []netip.Prefix) []string {
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = p.String()
	}
	return out
}

func decodePanelJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodePanelJSONLimit(w, r, dst, maxVpnPanelBodyBytes)
}

func decodePanelJSONLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writePanelJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writePanelError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writePanelJSON(w, status, map[string]string{"error": msg})
		return
	}
	http.Error(w, msg, status)
}

func vpnPanelDesiredPath(stateDir string) string {
	return filepath.Join(resolvedVpnPanelStateDir(stateDir), vpnPanelDesiredStateFile)
}

func resolvedVpnPanelStateDir(stateDir string) string {
	if strings.TrimSpace(stateDir) == "" {
		return defaultVpnPanelStateDir()
	}
	return stateDir
}

func hasVpnPanelPFToken(stateDir string) bool {
	_, err := os.Stat(filepath.Join(resolvedVpnPanelStateDir(stateDir), vpnPanelPFTokenFile))
	return err == nil
}

func isActiveAlwaysOnDesired(ds vpnPanelDesiredState) bool {
	defActive := isDefaultActionActive(ds.DefaultAction) || ds.DefaultEnabled
	return ds.AlwaysOn && (defActive || ds.Killswitch || len(ds.SplitRoutes) > 0)
}

func loadVpnPanelDesiredState(stateDir string) (vpnPanelDesiredState, bool, error) {
	raw, err := os.ReadFile(vpnPanelDesiredPath(stateDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return vpnPanelDesiredState{}, false, nil
		}
		return vpnPanelDesiredState{}, false, err
	}
	var aux struct {
		vpnPanelDesiredState
		DefaultActionSnake string `json:"default_action,omitempty"`
	}
	if err := json.Unmarshal(raw, &aux); err != nil {
		return vpnPanelDesiredState{}, false, fmt.Errorf("parse %s: %w", vpnPanelDesiredPath(stateDir), err)
	}
	ds := aux.vpnPanelDesiredState
	if ds.DefaultAction == "" && aux.DefaultActionSnake != "" {
		ds.DefaultAction = strings.TrimSpace(aux.DefaultActionSnake)
	}
	if ds.DefaultAction != "" {
		ds.DefaultAction = strings.TrimSpace(ds.DefaultAction)
		ds.DefaultEnabled = (ds.DefaultAction == "exit")
	} else if ds.DefaultEnabled {
		ds.DefaultAction = "exit"
	} else {
		ds.DefaultAction = "drop"
	}
	return ds, true, nil
}

func hasActiveAlwaysOnDesiredState(stateDir string) bool {
	return hasActiveAlwaysOnDesiredStateLogged(slog.Default(), stateDir)
}

func hasActiveAlwaysOnDesiredStateLogged(l *slog.Logger, stateDir string) bool {
	ds, ok, err := loadVpnPanelDesiredState(stateDir)
	if err != nil {
		if hasVpnPanelPFToken(stateDir) {
			if l == nil {
				l = slog.Default()
			}
			l.Error("Failed to parse vpn_panel desired.json while pf.token is present; keeping PF killswitch fail-closed (run `sudo nebula -vpn-restore` to recover)",
				"stateDir", stateDir, "error", err)
			return true
		}
		return false
	}
	return ok && isActiveAlwaysOnDesired(ds)
}

func (p *vpnPanel) hasPersistedAlwaysOnKillswitch(stateDir string) bool {
	ds, ok, err := loadVpnPanelDesiredState(stateDir)
	if err != nil {
		if hasVpnPanelPFToken(stateDir) {
			p.l.Error("Failed to parse vpn_panel desired.json on Close while pf.token is present; preserving PF killswitch fail-closed (run `sudo nebula -vpn-restore` to recover)",
				"stateDir", stateDir, "error", err)
			return true
		}
		return false
	}
	return ok && ds.AlwaysOn && ds.Killswitch
}

func saveVpnPanelDesiredState(stateDir string, ds vpnPanelDesiredState) error {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = defaultVpnPanelStateDir()
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state_dir %q: %w", stateDir, err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return fmt.Errorf("chmod state_dir %q: %w", stateDir, err)
	}
	raw, err := json.MarshalIndent(ds, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stateDir, "desired-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, vpnPanelDesiredPath(stateDir)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (p *vpnPanel) persistDesiredStateLocked(ec *exitClient) error {
	p.mu.Lock()
	stateDir := p.cfg.StateDir
	ds := vpnPanelDesiredState{
		BasePolicyRev:  p.basePolicyRev,
		RoutingProfile: p.routingProfile,
		AlwaysOn:       p.alwaysOn,
		Killswitch:     p.killswitch,
		BlockIPv6:      p.blockIPv6,
		ManageDNS:      p.manageDNS,
		DNSServers:     addrsToStrings(p.dnsServers),
		BypassCIDRs:    prefixesToStrings(p.bypassCIDRs),
		Exits:          []string{},
		SplitRoutes:    []ExitSplitRoute{},
	}
	p.mu.Unlock()

	if ec != nil {
		snap := ec.Snapshot(time.Now())
		ds.DefaultEnabled = snap.DefaultEnabled
		ds.DefaultAction = snap.DefaultAction
		ds.Exits = addrsToStrings(snap.Exits)
		ds.BlockedExits = slices.Clone(snap.LocalBlockedExits)
		if snap.ActiveExit.IsValid() {
			ds.ActiveExit = snap.ActiveExit.String()
		}
		manualStr := snap.ManualExit
		ds.ManualExit = &manualStr
		ds.AutoFailover = snap.AutoFailover
		ds.AutoFailback = snap.AutoFailback
		ds.SplitRoutes = nonNilSplitRoutes(snap.SplitRoutes)
	}
	return saveVpnPanelDesiredState(stateDir, ds)
}

func (p *vpnPanel) restoreDesiredOrRecover() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	closed := p.closed
	stateDir := p.cfg.StateDir
	p.mu.Unlock()
	if closed {
		return
	}

	ds, found, err := loadVpnPanelDesiredState(stateDir)
	if err != nil {
		if hasVpnPanelPFToken(stateDir) {
			p.l.Error("Corrupt vpn_panel desired.json while pf.token is present; keeping PF killswitch fail-closed (run `sudo nebula -vpn-restore` to recover)",
				"stateDir", stateDir, "error", err)
			return
		}
		p.l.Warn("Failed to read vpn_panel desired state", "stateDir", stateDir, "error", err)
	}
	if found {
		p.mu.Lock()
		p.basePolicyRev = ds.BasePolicyRev
		p.routingProfile = ds.RoutingProfile
		p.mu.Unlock()
	}
	if found && isActiveAlwaysOnDesired(ds) {
		p.applyDesiredStateLocked(ds)
		return
	}
	if found {
		if ec := p.exitClient(); ec != nil {
			if err := restoreExitPreferencesFromDesired(ec, ds); err != nil {
				p.l.Warn("Failed to restore exit_client preferences from desired.json", "error", err)
			}
		}
	}
	if !p.startupRecovered && p.driver != nil {
		if err := p.driver.Recover(); err != nil {
			p.l.Warn("Failed to recover leftover vpn_panel OS state", "error", err)
		}
		p.startupRecovered = true
	}
}

func (p *vpnPanel) applyDesiredStateLocked(ds vpnPanelDesiredState) {
	dns, err := parseDNSAddrStrings("desired.dnsServers", ds.DNSServers)
	if err != nil {
		p.l.Warn("Invalid DNS in desired.json; falling back to config defaults", "error", err)
		p.mu.Lock()
		dns = slices.Clone(p.dnsServers)
		p.mu.Unlock()
	}
	bypass, err := parseBypassPrefixStrings("desired.bypassCIDRs", ds.BypassCIDRs)
	if err != nil {
		p.l.Warn("Invalid bypassCIDRs in desired.json; falling back to config defaults", "error", err)
		p.mu.Lock()
		bypass = slices.Clone(p.bypassCIDRs)
		p.mu.Unlock()
	}

	var snap ExitClientSnapshot
	ec := p.exitClient()
	if ec != nil {
		if err := configureExitClientFromDesired(ec, ds); err != nil {
			p.l.Warn("Failed to restore exit_client from desired.json", "error", err)
		}
		snap = ec.Snapshot(time.Now())
		ec.SetPinnedViaIPs(desiredPinnedDNSIPs(snap.DefaultAction, ds.ManageDNS, dns))
		snap = ec.Snapshot(time.Now())
	} else {
		act := ds.DefaultAction
		if act == "" {
			if ds.DefaultEnabled {
				act = "exit"
			} else {
				act = "drop"
			}
		}
		snap = ExitClientSnapshot{
			DefaultEnabled: act == "exit",
			DefaultAction:  act,
			SplitRoutes:    slices.Clone(ds.SplitRoutes),
		}
	}

	p.mu.Lock()
	p.basePolicyRev = ds.BasePolicyRev
	p.routingProfile = ds.RoutingProfile
	p.alwaysOn = ds.AlwaysOn
	p.killswitch = ds.Killswitch
	p.blockIPv6 = ds.BlockIPv6
	p.manageDNS = ds.ManageDNS
	p.dnsServers = dns
	p.bypassCIDRs = bypass
	p.mu.Unlock()

	applyReq := p.buildOSApplyRequest(snap, ds.Killswitch, ds.BlockIPv6, ds.ManageDNS, dns, bypass)
	policy := p.buildOSRoutePolicy(ec, snap, ds.BlockIPv6, ds.ManageDNS, dns)
	if err := p.applyOSWithPolicy(applyReq, policy); err != nil {
		if !applyReq.isEmpty() {
			p.mu.Lock()
			p.osActive = true
			p.pendingNetReapply = true
			p.mu.Unlock()
		}
		p.l.Error("Failed to re-apply Always-On desired OS state on startup", "error", err)
		return
	}
	p.lastAppliedExitGen = snap.Gen
	p.l.Info("Restored vpn_panel Always-On desired state in-place",
		"defaultEnabled", snap.DefaultEnabled,
		"defaultAction", snap.DefaultAction,
		"killswitch", ds.Killswitch,
		"splitRoutes", len(snap.SplitRoutes),
	)
}

func parseDesiredBlockedExits(rawList []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(rawList))
	for i, raw := range rawList {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("desired.blockedExits[%d] %q: %w", i, raw, err)
		}
		out = append(out, ip.Unmap())
	}
	return out, nil
}

func resolveDesiredManualExit(ds vpnPanelDesiredState) (netip.Addr, error) {
	if ds.ManualExit != nil {
		raw := strings.TrimSpace(*ds.ManualExit)
		if raw == "" {
			return netip.Addr{}, nil
		}
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("desired.manualExit %q: %w", raw, err)
		}
		return ip.Unmap(), nil
	}
	// Legacy v0.4.1 desired.json without manualExit field: treat a non-first
	// activeExit as manualExit so upgrading preserves a manually chosen exit.
	rawActive := strings.TrimSpace(ds.ActiveExit)
	if rawActive != "" && (len(ds.Exits) == 0 || rawActive != strings.TrimSpace(ds.Exits[0])) {
		if ip, err := netip.ParseAddr(rawActive); err == nil && ip.IsValid() {
			return ip.Unmap(), nil
		}
	}
	return netip.Addr{}, nil
}

func resolveDesiredActiveExit(ec *exitClient, rawActive string, localBlocked []netip.Addr, manualAddr netip.Addr, effectiveExits []netip.Addr) (*netip.Addr, error) {
	s := strings.TrimSpace(rawActive)
	if s == "" {
		return nil, nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return nil, fmt.Errorf("activeExit %q: %w", s, err)
	}
	addr := ip.Unmap()
	if slices.Contains(localBlocked, addr) {
		return nil, nil
	}
	if ec != nil {
		snap := ec.Snapshot(time.Now())
		for _, rawCfg := range snap.ConfigBlockedExits {
			if cfgIP, cfgErr := netip.ParseAddr(strings.TrimSpace(rawCfg)); cfgErr == nil && cfgIP.Unmap() == addr {
				return nil, nil
			}
		}
	}
	// In auto mode (manualExit == ""), only restore activeExit if it is still
	// present in the effective exits list; otherwise let startup pick the first
	// unblocked configured exit.
	if !manualAddr.IsValid() && !slices.Contains(effectiveExits, addr) {
		return nil, nil
	}
	return &addr, nil
}

func restoreExitPreferencesFromDesired(ec *exitClient, ds vpnPanelDesiredState) error {
	localBlocked, err := parseDesiredBlockedExits(ds.BlockedExits)
	if err != nil {
		return err
	}
	manualAddr, err := resolveDesiredManualExit(ds)
	if err != nil {
		return err
	}
	var snapExits []netip.Addr
	if ec != nil {
		snapExits = ec.Snapshot(time.Now()).Exits
	}
	activePtr, err := resolveDesiredActiveExit(ec, ds.ActiveExit, localBlocked, manualAddr, snapExits)
	if err != nil {
		return err
	}
	return ec.Configure(ExitClientUpdate{
		LocalBlockedExits: &localBlocked,
		ManualExit:        &manualAddr,
		ActiveExit:        activePtr,
	})
}

func configureExitClientFromDesired(ec *exitClient, ds vpnPanelDesiredState) error {
	req := vpnPanelUpdateRequest{
		Exits:        &ds.Exits,
		AutoFailover: &ds.AutoFailover,
		AutoFailback: &ds.AutoFailback,
	}
	if ds.DefaultAction != "" {
		act := ds.DefaultAction
		req.DefaultAction = &act
	} else {
		def := ds.DefaultEnabled
		req.DefaultEnabled = &def
	}
	upd, err := buildExitClientUpdate(req)
	if err != nil {
		return err
	}
	localBlocked, err := parseDesiredBlockedExits(ds.BlockedExits)
	if err != nil {
		return err
	}
	upd.LocalBlockedExits = &localBlocked
	manualAddr, err := resolveDesiredManualExit(ds)
	if err != nil {
		return err
	}
	upd.ManualExit = &manualAddr
	var effectiveExits []netip.Addr
	if upd.Exits != nil {
		effectiveExits = *upd.Exits
	}
	activePtr, err := resolveDesiredActiveExit(ec, ds.ActiveExit, localBlocked, manualAddr, effectiveExits)
	if err != nil {
		return err
	}
	upd.ActiveExit = activePtr
	routes := slices.Clone(ds.SplitRoutes)
	upd.SplitRoutes = &routes
	// RouteSets intentionally stays nil so desired restore never wipes YAML/synced route_sets.
	return ec.Configure(upd)
}

// RestoreVpnPanelState recovers any persisted host OS routing, PF killswitch,
// and DNS state under stateDir and removes desired.json so an operator can
// always escape an Always-On killswitch even when the daemon is stopped.
func RestoreVpnPanelState(l *slog.Logger, stateDir string) error {
	return restoreVpnPanelStateWithDriver(l, stateDir, nil)
}

func restoreVpnPanelStateWithDriver(l *slog.Logger, stateDir string, driver vpnOSDriver) error {
	if l == nil {
		l = slog.Default()
	}
	if strings.TrimSpace(stateDir) == "" {
		stateDir = defaultVpnPanelStateDir()
	}
	if driver == nil {
		driver = newVpnOSDriver(l, stateDir)
	}
	var errs []error
	if err := driver.Recover(); err != nil {
		errs = append(errs, fmt.Errorf("recover vpn_panel OS state: %w", err))
	}
	desiredPath := vpnPanelDesiredPath(stateDir)
	if err := os.Remove(desiredPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove %s: %w", desiredPath, err))
	}
	return errors.Join(errs...)
}
