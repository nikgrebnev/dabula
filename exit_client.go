package nebula

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/routetable"
)

const (
	defaultExitFailoverInterval           = 3 * time.Second
	defaultExitFailoverThreshold          = 3
	minExitColdGrace                      = 15 * time.Second
	defaultExitRebindGrace                = 8 * time.Second
	defaultExitStandbyWarmupInterval      = 20 * time.Second
	defaultExitStandbyWarmupCount         = 2
	maxExitStandbyWarmupCount             = 3
	maxExitRouteSetWarmupCount            = 32
	maxDynamicSplitRoutes                 = 4096
	failbackMinRTTImproveMs               = 10.0
	failbackMinRTTFraction                = 0.2
	failbackHigherPriorityMinRTTImproveMs = 5.0
	failbackHigherPriorityMinRTTFraction  = 0.15
)

var ipv4BroadcastAddr = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// ExitSplitRoute overrides default exit routing for destinations matching CIDR.
// Either Direct is true (bypass default exit) or Via names a single exit VPN IP.
type ExitSplitRoute struct {
	CIDR    netip.Prefix `json:"cidr"`
	Via     netip.Addr   `json:"via,omitzero"`
	Direct  bool         `json:"direct,omitempty"`
	Comment string       `json:"comment,omitempty"`
}

// DynamicSplitRouteEntry describes a temporary DNS-resolved split route
// injected into exitClient's longest-prefix table until TTL expires.
type DynamicSplitRouteEntry struct {
	Prefix netip.Prefix
	Route  ExitSplitRoute
	TTL    time.Duration
	Domain string
}

type dynamicSplitRoute struct {
	route     ExitSplitRoute
	expiresAt time.Time
	domain    string
}

// ExitRouteSetConfig configures an external CIDR-list or GeoIP MMDB route set
// for exitClient routing overrides.
type ExitRouteSetConfig struct {
	Name          string                `yaml:"name" json:"name"`
	Type          string                `yaml:"type" json:"type"`
	Path          string                `yaml:"path" json:"path,omitempty"`
	Asset         string                `yaml:"asset" json:"asset,omitempty"`
	Countries     []string              `yaml:"countries" json:"countries,omitempty"`
	Action        string                `yaml:"action" json:"action"`
	Via           []netip.Addr          `yaml:"via" json:"via,omitempty"`
	ExitGroup     string                `yaml:"exit_group" json:"exit_group,omitempty"`
	WatchInterval time.Duration         `yaml:"watch_interval" json:"watch_interval,omitempty"`
	Optional      bool                  `yaml:"optional" json:"optional,omitempty"`
	Bounds        routetable.CIDRBounds `yaml:"bounds,omitempty" json:"bounds,omitzero"`
}

// ExitClientConfig holds configuration for client-side Active-Standby exit
// gateway routing and CIDR split policies. Traffic is never ECMP-balanced across
// exits; only one exit is active for default traffic at any time.
type ExitClientConfig struct {
	DefaultEnabled        bool
	DefaultAction         string
	DefaultActionExplicit bool
	DirectMode            string
	Exits                 []netip.Addr
	BlockedExits          []netip.Addr
	ExitGroups            map[string][]netip.Addr
	PinManualExit         bool
	AutoFailover          bool
	AutoFailback          bool
	FailoverInterval      time.Duration
	FailoverThreshold     int
	StandbyWarmupInterval time.Duration
	StandbyWarmupCount    int
	SplitRoutes           []ExitSplitRoute
	RouteSets             []ExitRouteSetConfig
}

// ExitClientUpdate carries a partial or full runtime update for exitClient.
// Nil pointer fields retain their current values; non-nil slice or map pointers
// replace the value (an empty non-nil slice or map clears it).
type ExitClientUpdate struct {
	DefaultEnabled        *bool   `json:"defaultEnabled,omitempty"`
	DefaultAction         *string `json:"defaultAction,omitempty"`
	defaultActionExplicit *bool
	Exits                 *[]netip.Addr            `json:"exits,omitempty"`
	BlockedExits          *[]netip.Addr            `json:"blockedExits,omitempty"`
	LocalBlockedExits     *[]netip.Addr            `json:"localBlockedExits,omitempty"`
	ExitGroups            *map[string][]netip.Addr `json:"exitGroups,omitempty"`
	ActiveExit            *netip.Addr              `json:"activeExit,omitempty"`
	ManualExit            *netip.Addr              `json:"manualExit,omitempty"`
	PinManualExit         *bool                    `json:"pinManualExit,omitempty"`
	AutoFailover          *bool                    `json:"autoFailover,omitempty"`
	AutoFailback          *bool                    `json:"autoFailback,omitempty"`
	FailoverInterval      *time.Duration           `json:"failoverInterval,omitempty"`
	FailoverThreshold     *int                     `json:"failoverThreshold,omitempty"`
	StandbyWarmupInterval *time.Duration           `json:"standbyWarmupInterval,omitempty"`
	StandbyWarmupCount    *int                     `json:"standbyWarmupCount,omitempty"`
	SplitRoutes           *[]ExitSplitRoute        `json:"splitRoutes,omitempty"`
	RouteSets             *[]ExitRouteSetConfig    `json:"routeSets,omitempty"`
}

// ExitNodeView is a live view of one candidate exit gateway (from mesh map
// linkFlagExitNat discovery and/or exit_client.exits configuration).
type ExitNodeView struct {
	VPNIP           netip.Addr `json:"vpnIp"`
	Name            string     `json:"name,omitempty"`
	Active          bool       `json:"active,omitempty"`
	Configured      bool       `json:"configured,omitempty"`
	Discovered      bool       `json:"discovered,omitempty"`
	Blocked         bool       `json:"blocked,omitempty"`
	BlockedByConfig bool       `json:"blockedByConfig,omitempty"`
	Direct          bool       `json:"direct"`
	Uplink          uint32     `json:"uplink,omitempty"`
	Via             netip.Addr `json:"via,omitzero"`
	Chain           netip.Addr `json:"chain,omitzero"`
	RTTMs           float64    `json:"rttMs,omitempty"`
	LossPct         float64    `json:"lossPct"`
	BulkState       string     `json:"bulkState,omitempty"`
	LowMTU          bool       `json:"lowMtu,omitempty"`
	AmRelay         bool       `json:"amRelay,omitempty"`
	AgeS            int        `json:"ageS,omitempty"`
	HasTunnel       bool       `json:"hasTunnel"`
	Healthy         bool       `json:"healthy"`
}

// exitRouteDecision represents the 4-state routing decision produced by exitClient.
type exitRouteDecision uint8

const (
	exitRouteNoMatch exitRouteDecision = iota
	exitRoutePeer
	exitRouteDirect
	exitRouteDrop
)

func (d exitRouteDecision) String() string {
	switch d {
	case exitRoutePeer:
		return "peer"
	case exitRouteDirect:
		return "direct"
	case exitRouteDrop:
		return "drop"
	default:
		return "no_match"
	}
}

// ExitRouteExplainResult describes the route evaluation outcome for RouteExplain
// without performing DNS lookups.
type ExitRouteExplainResult struct {
	IP            netip.Addr `json:"ip"`
	Layer         string     `json:"layer"`
	Decision      string     `json:"decision"`
	Target        netip.Addr `json:"target,omitzero"`
	Rule          string     `json:"rule,omitempty"`
	PendingSync   bool       `json:"pending_sync"`
	SkippedLayers []string   `json:"skipped_layers,omitempty"`
}

// ExitClientSnapshot is an immutable point-in-time view of exitClient state and
// enriched candidate exit health for runtime control APIs and the web panel.
type ExitClientSnapshot struct {
	DefaultEnabled        bool                    `json:"defaultEnabled"`
	DefaultAction         string                  `json:"defaultAction"`
	DefaultActionExplicit bool                    `json:"defaultActionExplicit"`
	ActiveExit            netip.Addr              `json:"activeExit,omitzero"`
	ManualExit            string                  `json:"manualExit,omitempty"`
	Exits                 []netip.Addr            `json:"exits"`
	BlockedExits          []string                `json:"blockedExits,omitempty"`
	ConfigBlockedExits    []string                `json:"configBlockedExits,omitempty"`
	LocalBlockedExits     []string                `json:"localBlockedExits,omitempty"`
	ExitGroups            map[string][]netip.Addr `json:"exitGroups,omitempty"`
	AppExits              []netip.Addr            `json:"appExits,omitempty"`
	AutoFailover          bool                    `json:"autoFailover"`
	AutoFailback          bool                    `json:"autoFailback"`
	FailoverInterval      time.Duration           `json:"failoverInterval"`
	FailoverThreshold     int                     `json:"failoverThreshold"`
	StandbyWarmupInterval time.Duration           `json:"standbyWarmupInterval"`
	StandbyWarmupCount    int                     `json:"standbyWarmupCount"`
	LastSwitchReason      string                  `json:"lastSwitchReason,omitempty"`
	LastSwitchAt          time.Time               `json:"lastSwitchAt,omitzero"`
	SplitRoutes           []ExitSplitRoute        `json:"splitRoutes"`
	RouteSets             []ExitRouteSetConfig    `json:"routeSets,omitempty"`
	PendingSync           bool                    `json:"pending_sync"`
	DirectSuppressed      bool                    `json:"direct_suppressed"`
	BlockingRouteSets     []string                `json:"blocking_route_sets,omitempty"`
	AvailableExits        []ExitNodeView          `json:"availableExits"`
	Gen                   uint64                  `json:"gen"`
}

// statusExitClient reports live exit_client state for /status.json when configured.
type statusExitClient struct {
	DefaultEnabled        bool                    `json:"defaultEnabled"`
	DefaultAction         string                  `json:"defaultAction"`
	DefaultActionExplicit bool                    `json:"defaultActionExplicit"`
	ActiveExit            string                  `json:"activeExit,omitempty"`
	ManualExit            string                  `json:"manualExit,omitempty"`
	Exits                 []string                `json:"exits"`
	BlockedExits          []string                `json:"blockedExits,omitempty"`
	ConfigBlockedExits    []string                `json:"configBlockedExits,omitempty"`
	LocalBlockedExits     []string                `json:"localBlockedExits,omitempty"`
	ExitGroups            map[string][]netip.Addr `json:"exitGroups,omitempty"`
	AutoFailover          bool                    `json:"autoFailover"`
	AutoFailback          bool                    `json:"autoFailback"`
	LastSwitchReason      string                  `json:"lastSwitchReason,omitempty"`
	LastSwitchAt          string                  `json:"lastSwitchAt,omitempty"`
	SplitRoutes           []ExitSplitRoute        `json:"splitRoutes"`
	RouteSets             []ExitRouteSetConfig    `json:"routeSets,omitempty"`
	PendingSync           bool                    `json:"pending_sync"`
	DirectSuppressed      bool                    `json:"direct_suppressed"`
	BlockingRouteSets     []string                `json:"blocking_route_sets,omitempty"`
	AvailableExits        []ExitNodeView          `json:"availableExits"`
}

// exitPeerHealth summarizes live tunnel health for one exit candidate.
type exitPeerHealth struct {
	Reachable           bool
	Direct              bool
	RTTMs               float64
	LossPct             float64
	LastProbeAt         time.Time
	BulkState           string
	HasTunnel           bool
	HasPendingHandshake bool
	ColdUnhealthy       bool
	Name                string
	Uplink              uint32
	Via                 netip.Addr
	Chain               netip.Addr
}

type peerColdState struct {
	coldSince time.Time
	attempted bool
	hadTunnel bool
}

// isHealthy reports whether an exit node is eligible to carry traffic. A cold
// exit with no tunnel yet is treated as healthy unless ColdUnhealthy is set
// after an attempted handshake/warmup exceeds the cold failover threshold.
func (h exitPeerHealth) isHealthy() bool {
	if h.ColdUnhealthy {
		return false
	}
	if !h.HasTunnel {
		return true
	}
	if !h.Reachable {
		return false
	}
	if h.LossPct >= 100 {
		return false
	}
	if h.BulkState == "cut" || h.BulkState == "fail" {
		return false
	}
	return true
}

func (h exitPeerHealth) hasMeasuredRTT() bool {
	return h.HasTunnel && h.RTTMs > 0 && !math.IsNaN(h.RTTMs) && !math.IsInf(h.RTTMs, 0)
}

func failoverReasonDetail(h exitPeerHealth) string {
	switch {
	case !h.HasTunnel:
		return "no-tunnel"
	case h.BulkState == "cut" || h.BulkState == "fail":
		return "bulk=" + h.BulkState
	case h.LossPct >= 100:
		return "loss=100%"
	case !h.Reachable:
		return "unreachable"
	default:
		return "unhealthy"
	}
}

const (
	recentDecisionsCap       = 64
	recentDecisionDedupSecs  = 2
	recentDecisionCacheSize  = 1024 // power of 2
	recentDecisionMaxTracked = 256
)

// ExitRouteSetStat reports aggregate hit telemetry for one configured route_set.
type ExitRouteSetStat struct {
	Name        string `json:"name"`
	Action      string `json:"action"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	LastHitUnix uint64 `json:"lastHitUnix"`
}

// ExitRecentDecision describes one deduplicated recent outbound routing decision.
type ExitRecentDecision struct {
	TsUnix   int64  `json:"tsUnix"`
	DstIP    string `json:"dstIP"`
	Decision string `json:"decision"`
	Layer    string `json:"layer"`
	RouteSet string `json:"routeSet"`
	Via      string `json:"via"`
}

type routeSetCounter struct {
	packets     atomic.Uint64
	bytes       atomic.Uint64
	lastHitUnix atomic.Uint64
}

type recentDecisionKey struct {
	dst      netip.Addr
	dec      exitRouteDecision
	routeSet string
}

type compiledRouteSet struct {
	name       string
	action     string
	optional   bool
	loaded     bool
	handle     *routetable.Handle
	unsub      func()
	candidates []netip.Addr
	stats      *routeSetCounter
}

// exitRouteSnapshot is swapped atomically so packet-path routing stays lock-free.
type exitRouteSnapshot struct {
	staticTable           *bart.Table[ExitSplitRoute]
	dynamicTable          *bart.Table[ExitSplitRoute]
	routeSets             []compiledRouteSet
	defaultEnabled        bool
	defaultAction         string
	defaultActionExplicit bool
	activeExit            netip.Addr
	pendingSync           bool
	directSuppressed      bool
	exits                 map[netip.Addr]struct{}
	blocked               map[netip.Addr]struct{}
}

type exitClientOptions struct {
	Config             ExitClientConfig
	PinManualExit      bool
	Logger             *slog.Logger
	Now                func() time.Time
	RebindGrace        time.Duration
	Probe              func(ip netip.Addr, now time.Time) exitPeerHealth
	MapNodes           func(now time.Time) []exitNatMapNode
	IsSelf             func(ip netip.Addr) bool
	OnChange           func(ExitClientSnapshot)
	WarmPeer           func(ip netip.Addr)
	RouteTableRegistry *routetable.Registry
	RouteSetResolver   func(assetID string) (string, bool)
}

// exitClient manages strict single-exit Active-Standby failover and 7-layer
// split/route-set/per-app routing on a Nebula client node.
type exitClient struct {
	l               *slog.Logger
	nowFn           func() time.Time
	probeFn         func(ip netip.Addr, now time.Time) exitPeerHealth
	mapFn           func(now time.Time) []exitNatMapNode
	hasMapDiscovery bool
	isSelfFn        func(ip netip.Addr) bool
	onChange        func(ExitClientSnapshot)
	warmPeerFn      func(ip netip.Addr)

	routeSnap          atomic.Pointer[exitRouteSnapshot]
	appRulesSnap       atomic.Pointer[appRulesSnapshot]
	uidResolver        atomic.Pointer[uidResolverHolder]
	healthSnap         atomic.Pointer[exitHealthSnapshot]
	probePortOverrides atomic.Pointer[map[uint16]netip.Addr]

	appMu       sync.Mutex
	appGen      uint64
	flowCache   *appFlowCache
	probeMu     sync.Mutex
	peerCold    map[netip.Addr]peerColdState
	probePortMu sync.Mutex
	routeSetMu  sync.Mutex

	routeSetStatsMu  sync.Mutex
	routeSetCounters map[string]*routeSetCounter

	// decisionDedup holds a lock-free direct-mapped 2-second deduplication cache
	// packing (tag32 << 32 | tsUnix32) into a single atomic.Uint64 per slot.
	decisionDedup  [recentDecisionCacheSize]atomic.Uint64
	recentMu       sync.Mutex
	recentRing     [recentDecisionsCap]ExitRecentDecision
	recentHead     int
	recentCount    int
	recentLastSeen map[recentDecisionKey]int64

	mu                  sync.Mutex
	cfg                 ExitClientConfig
	localBlockedExits   []netip.Addr
	pinManualExit       bool
	exitPool            map[netip.Addr]struct{}
	exitPoolOrder       []netip.Addr
	activeExit          netip.Addr
	manualExit          netip.Addr
	gen                 uint64
	unhealthyTicks      int
	lastUnhealthyAt     time.Time
	coldSince           time.Time
	rebindGraceDuration time.Duration
	rebindAt            time.Time
	rebindGraceUntil    time.Time
	failbackCandidate   netip.Addr
	failbackTicks       int
	lastSwitchReason    string
	lastSwitchAt        time.Time
	dynamicRoutes       map[netip.Prefix]dynamicSplitRoute

	pinnedViaIPs        []netip.Addr
	cachedStaticTable   *bart.Table[ExitSplitRoute]
	cachedStaticExits   map[netip.Addr]struct{}
	cachedRouteSets     []compiledRouteSet
	cachedRouteSetExits map[netip.Addr]struct{}
	pendingSync         bool
	directSuppressed    bool
	blockingRouteSets   []string

	rtReg                 *routetable.Registry
	ownsRTReg             bool
	assetResolver         func(assetID string) (string, bool)
	onRouteChange         func()
	onDynamicRoutesChange func()
	onConfigReloaded      func()

	started    bool
	closed     bool
	stopCh     chan struct{}
	wakeCh     chan struct{}
	degradedCh chan struct{}
	wg         sync.WaitGroup
}

func isDefaultActionActive(action string) bool {
	return action == "exit" || action == "direct"
}

func defaultExitClientConfig() ExitClientConfig {
	return ExitClientConfig{
		DefaultEnabled:        false,
		DefaultAction:         "drop",
		AutoFailover:          true,
		AutoFailback:          false,
		FailoverInterval:      defaultExitFailoverInterval,
		FailoverThreshold:     defaultExitFailoverThreshold,
		StandbyWarmupInterval: defaultExitStandbyWarmupInterval,
		StandbyWarmupCount:    defaultExitStandbyWarmupCount,
	}
}

func newExitClient(opts exitClientOptions) (*exitClient, error) {
	cfg, err := normalizeExitClientConfig(opts.Config, opts.IsSelf)
	if err != nil {
		return nil, err
	}
	l := opts.Logger
	if l == nil {
		l = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	probeFn := opts.Probe
	if probeFn == nil {
		probeFn = func(netip.Addr, time.Time) exitPeerHealth { return exitPeerHealth{} }
	}
	mapFn := opts.MapNodes
	if mapFn == nil {
		mapFn = func(time.Time) []exitNatMapNode { return nil }
	}

	rebindGrace := opts.RebindGrace
	if rebindGrace <= 0 {
		rebindGrace = defaultExitRebindGrace
	}

	pinManualExit := opts.PinManualExit || cfg.PinManualExit
	cfg.PinManualExit = pinManualExit

	ec := &exitClient{
		l:                   l,
		nowFn:               nowFn,
		probeFn:             probeFn,
		mapFn:               mapFn,
		hasMapDiscovery:     opts.MapNodes != nil,
		isSelfFn:            opts.IsSelf,
		onChange:            opts.OnChange,
		warmPeerFn:          opts.WarmPeer,
		cfg:                 cfg,
		pinManualExit:       pinManualExit,
		rebindGraceDuration: rebindGrace,
		flowCache:           newAppFlowCache(appFlowCacheMaxEntries),
		rtReg:               opts.RouteTableRegistry,
		assetResolver:       opts.RouteSetResolver,
		stopCh:              make(chan struct{}),
		wakeCh:              make(chan struct{}, 1),
		degradedCh:          make(chan struct{}, 1),
	}
	blocked := buildBlockedExitSet(cfg.BlockedExits, nil)
	for _, ip := range cfg.Exits {
		if _, isBlk := blocked[ip.Unmap()]; !isBlk {
			ec.activeExit = ip
			break
		}
	}
	ec.rebuildStaticTableLocked()
	if len(cfg.RouteSets) > 0 {
		compiled, reg, ownsReg := ec.buildCompiledRouteSets(cfg.RouteSets, cfg.ExitGroups, blocked, ec.rtReg, ec.ownsRTReg, ec.assetResolver)
		ec.rtReg = reg
		ec.ownsRTReg = ownsReg
		ec.setCompiledRouteSetsLocked(compiled)
	}
	ec.publishSnapshotLocked()
	return ec, nil
}

func newExitClientForInterface(l *slog.Logger, c *config.C, ifce *Interface, initial ExitClientConfig) (*exitClient, error) {
	// Reusable goroutine-local buffers for zero-alloc standby keepalive/warmup probes.
	var warmMu sync.Mutex
	warmNB := make([]byte, 12)
	warmOut := make([]byte, mtu)

	ec, err := newExitClient(exitClientOptions{
		Config: initial,
		Logger: l,
		Probe: func(ip netip.Addr, now time.Time) exitPeerHealth {
			return probeInterfacePeerHealth(ifce, ip, now)
		},
		MapNodes: func(now time.Time) []exitNatMapNode {
			if ifce == nil || ifce.lightHouse == nil {
				return nil
			}
			return ifce.lightHouse.exitNatMapNodes(now)
		},
		IsSelf: func(ip netip.Addr) bool {
			return ifce != nil && ifce.myVpnAddrsTable != nil && ifce.myVpnAddrsTable.Contains(ip)
		},
		WarmPeer: func(ip netip.Addr) {
			if ifce == nil || !ip.IsValid() {
				return
			}
			warmMu.Lock()
			ifce.SendMessageToVpnAddr(header.Test, header.TestRequest, ip, nil, warmNB, warmOut)
			warmMu.Unlock()
		},
	})
	if err != nil {
		return nil, err
	}
	if c != nil {
		c.RegisterReloadCallback(ec.ReloadConfig)
	}
	return ec, nil
}

func decisionToLegacy(dec exitRouteDecision, gw netip.Addr) (netip.Addr, bool) {
	switch dec {
	case exitRoutePeer:
		return gw, true
	case exitRouteDirect, exitRouteDrop:
		return netip.Addr{}, true
	default:
		return netip.Addr{}, false
	}
}

// RouteExplicit evaluates routing Layers 2-5 (probePortOverrides, staticTable,
// dynamicTable, routeSets) without falling through to Layer 6 or Layer 7.
func (ec *exitClient) RouteExplicit(fp *firewall.Packet) (exitRouteDecision, netip.Addr) {
	return ec.RouteExplicitWithLen(fp, 0)
}

// RouteExplicitWithLen evaluates routing Layers 2-5 and attributes pktBytes to
// any matched route_set telemetry counter.
func (ec *exitClient) RouteExplicitWithLen(fp *firewall.Packet, pktBytes uint64) (exitRouteDecision, netip.Addr) {
	if ec == nil || fp == nil || !fp.RemoteAddr.IsValid() {
		return exitRouteNoMatch, netip.Addr{}
	}
	dst := fp.RemoteAddr.Unmap()
	// Layer 2: per-source-port probe overrides.
	if m := ec.probePortOverrides.Load(); m != nil {
		if fp.LocalPort != 0 && (fp.Protocol == iputil.IPProtocolTCP || fp.Protocol == iputil.IPProtocolUDP) {
			if target, ok := (*m)[fp.LocalPort]; ok && target.IsValid() {
				ec.recordDecision(dst, exitRoutePeer, "layer2:probe_port_overrides", "", target)
				return exitRoutePeer, target
			}
		}
	}
	snap := ec.routeSnap.Load()
	if snap == nil {
		return exitRouteNoMatch, netip.Addr{}
	}
	// Layer 3: static split_routes + pinnedViaIPs (LPM).
	if snap.staticTable != nil {
		if rule, ok := snap.staticTable.Lookup(dst); ok {
			if rule.Direct {
				ec.recordDecision(dst, exitRouteDirect, "layer3:static_split", "", netip.Addr{})
				return exitRouteDirect, netip.Addr{}
			}
			ec.recordDecision(dst, exitRoutePeer, "layer3:static_split", "", rule.Via)
			return exitRoutePeer, rule.Via
		}
	}
	// Layer 4: MeshDNS dynamic split routes (LPM).
	if snap.dynamicTable != nil {
		if rule, ok := snap.dynamicTable.Lookup(dst); ok {
			if rule.Direct {
				ec.recordDecision(dst, exitRouteDirect, "layer4:dynamic_split", "", netip.Addr{})
				return exitRouteDirect, netip.Addr{}
			}
			ec.recordDecision(dst, exitRoutePeer, "layer4:dynamic_split", "", rule.Via)
			return exitRoutePeer, rule.Via
		}
	}
	// Layer 5: declared route_sets in priority order.
	if len(snap.routeSets) > 0 {
		seenBlockingUnloaded := false
		for i := range snap.routeSets {
			rs := &snap.routeSets[i]
			if !rs.loaded {
				if !rs.optional && rs.action != "direct" {
					seenBlockingUnloaded = true
				}
				continue
			}
			if !rs.handle.Contains(dst) {
				continue
			}
			nowUnix := ec.now().Unix()
			if rs.stats != nil {
				rs.stats.packets.Add(1)
				if pktBytes > 0 {
					rs.stats.bytes.Add(pktBytes)
				}
				if nowUnix > 0 {
					u := uint64(nowUnix)
					if rs.stats.lastHitUnix.Load() != u {
						rs.stats.lastHitUnix.Store(u)
					}
				}
			}
			switch rs.action {
			case "direct":
				if seenBlockingUnloaded {
					ec.recordDecisionAt(nowUnix, dst, exitRouteDrop, "layer5:route_set", rs.name, netip.Addr{})
					return exitRouteDrop, netip.Addr{}
				}
				ec.recordDecisionAt(nowUnix, dst, exitRouteDirect, "layer5:route_set", rs.name, netip.Addr{})
				return exitRouteDirect, netip.Addr{}
			case "drop":
				ec.recordDecisionAt(nowUnix, dst, exitRouteDrop, "layer5:route_set", rs.name, netip.Addr{})
				return exitRouteDrop, netip.Addr{}
			case "via":
				if len(rs.candidates) == 0 {
					ec.recordDecisionAt(nowUnix, dst, exitRouteDrop, "layer5:route_set", rs.name, netip.Addr{})
					return exitRouteDrop, netip.Addr{}
				}
				target := selectFirstHealthyCandidate(rs.candidates, ec.healthSnap.Load())
				ec.recordDecisionAt(nowUnix, dst, exitRoutePeer, "layer5:route_set", rs.name, target)
				return exitRoutePeer, target
			}
		}
	}
	return exitRouteNoMatch, netip.Addr{}
}

func (ec *exitClient) counterForRouteSet(name string) *routeSetCounter {
	ec.routeSetStatsMu.Lock()
	defer ec.routeSetStatsMu.Unlock()
	if ec.routeSetCounters == nil {
		ec.routeSetCounters = make(map[string]*routeSetCounter)
	}
	c, ok := ec.routeSetCounters[name]
	if !ok {
		c = &routeSetCounter{}
		ec.routeSetCounters[name] = c
	}
	return c
}

// RouteSetStats returns per-route_set packet/byte hit statistics in declared order.
func (ec *exitClient) RouteSetStats() []ExitRouteSetStat {
	if ec == nil {
		return []ExitRouteSetStat{}
	}
	snap := ec.routeSnap.Load()
	if snap == nil || len(snap.routeSets) == 0 {
		return []ExitRouteSetStat{}
	}
	out := make([]ExitRouteSetStat, 0, len(snap.routeSets))
	for i := range snap.routeSets {
		rs := &snap.routeSets[i]
		st := ExitRouteSetStat{
			Name:   rs.name,
			Action: rs.action,
		}
		if rs.stats != nil {
			st.Packets = rs.stats.packets.Load()
			st.Bytes = rs.stats.bytes.Load()
			st.LastHitUnix = rs.stats.lastHitUnix.Load()
		}
		out = append(out, st)
	}
	return out
}

// RecentDecisions returns up to 64 deduplicated recent routing decisions,
// ordered newest-first.
func (ec *exitClient) RecentDecisions() []ExitRecentDecision {
	if ec == nil {
		return []ExitRecentDecision{}
	}
	ec.recentMu.Lock()
	defer ec.recentMu.Unlock()
	if ec.recentCount == 0 {
		return []ExitRecentDecision{}
	}
	out := make([]ExitRecentDecision, ec.recentCount)
	for i := 0; i < ec.recentCount; i++ {
		idx := (ec.recentHead - 1 - i + recentDecisionsCap) % recentDecisionsCap
		out[i] = ec.recentRing[idx]
	}
	return out
}

func (ec *exitClient) recordDecision(dst netip.Addr, dec exitRouteDecision, layer, routeSet string, via netip.Addr) {
	if ec == nil || !dst.IsValid() {
		return
	}
	ec.recordDecisionAt(ec.now().Unix(), dst, dec, layer, routeSet, via)
}

func (ec *exitClient) recordDecisionAt(nowUnix int64, dst netip.Addr, dec exitRouteDecision, layer, routeSet string, via netip.Addr) {
	if ec == nil || !dst.IsValid() {
		return
	}
	useFastCache := nowUnix > 0 && nowUnix <= math.MaxUint32
	var (
		slotIdx uint64
		tag     uint32
	)
	if useFastCache {
		h := hashDecisionKey(dst, dec, routeSet)
		slotIdx = h & (recentDecisionCacheSize - 1)
		tag = uint32(h>>32) | 1
		packed := ec.decisionDedup[slotIdx].Load()
		if uint32(packed>>32) == tag {
			prevU32 := uint32(packed)
			nowU32 := uint32(nowUnix)
			if nowU32 >= prevU32 && nowU32-prevU32 < recentDecisionDedupSecs {
				return
			}
		}
	}

	key := recentDecisionKey{
		dst:      dst,
		dec:      dec,
		routeSet: routeSet,
	}

	ec.recentMu.Lock()
	if ec.recentLastSeen == nil {
		ec.recentLastSeen = make(map[recentDecisionKey]int64, 64)
	}
	if prev, ok := ec.recentLastSeen[key]; ok && nowUnix >= prev && nowUnix-prev < recentDecisionDedupSecs {
		ec.recentMu.Unlock()
		if useFastCache {
			ec.decisionDedup[slotIdx].Store((uint64(tag) << 32) | uint64(uint32(prev)))
		}
		return
	}
	if len(ec.recentLastSeen) >= recentDecisionMaxTracked {
		for k, ts := range ec.recentLastSeen {
			if nowUnix < ts || nowUnix-ts >= recentDecisionDedupSecs {
				delete(ec.recentLastSeen, k)
			}
		}
		if len(ec.recentLastSeen) >= recentDecisionMaxTracked {
			clear(ec.recentLastSeen)
		}
	}
	ec.recentLastSeen[key] = nowUnix

	viaStr := ""
	if via.IsValid() {
		viaStr = via.String()
	}
	ec.recentRing[ec.recentHead] = ExitRecentDecision{
		TsUnix:   nowUnix,
		DstIP:    dst.String(),
		Decision: dec.String(),
		Layer:    layer,
		RouteSet: routeSet,
		Via:      viaStr,
	}
	ec.recentHead = (ec.recentHead + 1) % recentDecisionsCap
	if ec.recentCount < recentDecisionsCap {
		ec.recentCount++
	}
	ec.recentMu.Unlock()

	if useFastCache {
		ec.decisionDedup[slotIdx].Store((uint64(tag) << 32) | uint64(uint32(nowUnix)))
	}
}

func hashDecisionKey(dst netip.Addr, dec exitRouteDecision, routeSet string) uint64 {
	const (
		fnvOffset64 = 14695981039346656037
		fnvPrime64  = 1099511628211
	)
	var h uint64 = fnvOffset64
	raw := dst.As16()
	for i := 0; i < len(raw); i++ {
		h ^= uint64(raw[i])
		h *= fnvPrime64
	}
	if dst.Is4() {
		h ^= 4
	} else {
		h ^= 6
	}
	h *= fnvPrime64
	h ^= uint64(dec)
	h *= fnvPrime64
	for i := 0; i < len(routeSet); i++ {
		h ^= uint64(routeSet[i])
		h *= fnvPrime64
	}
	return h
}

func selectFirstHealthyCandidate(candidates []netip.Addr, healthSnap *exitHealthSnapshot) netip.Addr {
	for _, cand := range candidates {
		if isExitHealthyInSnap(healthSnap, cand) {
			return cand
		}
	}
	return candidates[0]
}

// RouteFor returns the single exit gateway for dst, or (zero, true) when an
// explicit Direct split rule matched or traffic is dropped, or (zero, false)
// when exitClient does not handle dst.
func (ec *exitClient) RouteFor(dst netip.Addr) (netip.Addr, bool) {
	if ec == nil || !dst.IsValid() {
		return netip.Addr{}, false
	}
	fp := firewall.Packet{RemoteAddr: dst}
	return ec.RouteForPacket(&fp)
}

// Configure validates and applies a partial or full update atomically.
func (ec *exitClient) Configure(update ExitClientUpdate) error {
	_, err := ec.configureWithGen(update)
	return err
}

// SetManualExit restores or clears the preferred manual exit via Configure.
// An invalid (zero) address clears manualExit; a blocked address clears
// manualExit cleanly without failing.
func (ec *exitClient) SetManualExit(addr netip.Addr) error {
	if ec == nil {
		return errors.New("exit_client is unavailable")
	}
	return ec.Configure(ExitClientUpdate{ManualExit: &addr})
}

// SetLocalBlockedExits replaces the locally blocked exit list, immediately
// failing over if the active exit is now blocked, and returns the updated snapshot.
func (ec *exitClient) SetLocalBlockedExits(addrs []netip.Addr) (ExitClientSnapshot, error) {
	if ec == nil {
		return ExitClientSnapshot{}, errors.New("exit_client is unavailable")
	}
	cp := slices.Clone(addrs)
	if cp == nil {
		cp = []netip.Addr{}
	}
	if _, err := ec.configureWithGen(ExitClientUpdate{LocalBlockedExits: &cp}); err != nil {
		return ExitClientSnapshot{}, err
	}
	return ec.Snapshot(ec.now()), nil
}

// BlockExit adds addr to the locally blocked exit list, immediately failing
// over if addr is currently active, and returns the updated snapshot.
func (ec *exitClient) BlockExit(addr netip.Addr) (ExitClientSnapshot, error) {
	if ec == nil {
		return ExitClientSnapshot{}, errors.New("exit_client is unavailable")
	}
	ip, err := validateExitAddr(addr, ec.isSelfFn)
	if err != nil {
		return ExitClientSnapshot{}, err
	}

	ec.routeSetMu.Lock()
	ec.mu.Lock()
	if slices.Contains(ec.localBlockedExits, ip) {
		ec.mu.Unlock()
		ec.routeSetMu.Unlock()
		return ec.Snapshot(ec.now()), nil
	}
	nextLocal := append(slices.Clone(ec.localBlockedExits), ip)
	ec.mu.Unlock()

	_, err = ec.configureWithGenLockedRouteSet(ExitClientUpdate{LocalBlockedExits: &nextLocal}, true)
	if err != nil {
		return ExitClientSnapshot{}, err
	}
	return ec.Snapshot(ec.now()), nil
}

// UnblockExit removes addr from the locally blocked exit list and returns the
// updated snapshot. Exits blocked by config/control-plane policy cannot be
// unblocked locally.
func (ec *exitClient) UnblockExit(addr netip.Addr) (ExitClientSnapshot, error) {
	if ec == nil {
		return ExitClientSnapshot{}, errors.New("exit_client is unavailable")
	}
	ip, err := validateExitAddr(addr, ec.isSelfFn)
	if err != nil {
		return ExitClientSnapshot{}, err
	}

	ec.routeSetMu.Lock()
	ec.mu.Lock()
	if slices.Contains(ec.cfg.BlockedExits, ip) {
		ec.mu.Unlock()
		ec.routeSetMu.Unlock()
		return ExitClientSnapshot{}, fmt.Errorf("exit %s is blocked by config/control-plane policy and cannot be unblocked locally", ip)
	}
	idx := slices.Index(ec.localBlockedExits, ip)
	if idx < 0 {
		ec.mu.Unlock()
		ec.routeSetMu.Unlock()
		return ec.Snapshot(ec.now()), nil
	}
	nextLocal := slices.Delete(slices.Clone(ec.localBlockedExits), idx, idx+1)
	if nextLocal == nil {
		nextLocal = []netip.Addr{}
	}
	ec.mu.Unlock()

	_, err = ec.configureWithGenLockedRouteSet(ExitClientUpdate{LocalBlockedExits: &nextLocal}, true)
	if err != nil {
		return ExitClientSnapshot{}, err
	}
	return ec.Snapshot(ec.now()), nil
}

func (ec *exitClient) configureWithGen(update ExitClientUpdate) (uint64, error) {
	if ec == nil {
		return 0, errors.New("exit_client is unavailable")
	}
	ec.routeSetMu.Lock()
	return ec.configureWithGenLockedRouteSet(update, true)
}

// configureWithGenLockedRouteSet applies update with ec.routeSetMu already held.
// When unlockRouteSet is true, ec.routeSetMu is released on all return paths and
// strictly BEFORE invoking callbacks so re-entrant callbacks do not deadlock.
func (ec *exitClient) configureWithGenLockedRouteSet(update ExitClientUpdate, unlockRouteSet bool) (uint64, error) {
	unlockRS := func() {
		if unlockRouteSet {
			ec.routeSetMu.Unlock()
		}
	}
	if update.DefaultEnabled != nil && update.DefaultAction != nil {
		unlockRS()
		return 0, errors.New("exit_client: default_enabled and default_action are mutually exclusive")
	}
	var parsedLocalBlocked []netip.Addr
	if update.LocalBlockedExits != nil {
		var err error
		parsedLocalBlocked, err = normalizeExitAddrSlice("local_blocked_exits", *update.LocalBlockedExits, ec.isSelfFn)
		if err != nil {
			unlockRS()
			return 0, err
		}
	}
	now := ec.now()

	ec.mu.Lock()
	next, err := ec.mergeAndNormalizeUpdateLocked(update)
	if err != nil {
		ec.mu.Unlock()
		unlockRS()
		return 0, err
	}
	nextLocalBlocked := slices.Clone(ec.localBlockedExits)
	if update.LocalBlockedExits != nil {
		nextLocalBlocked = parsedLocalBlocked
	}
	nextBlockedSet := buildBlockedExitSet(next.BlockedExits, nextLocalBlocked)

	var nextManual netip.Addr
	hasManualUpdate := update.ManualExit != nil
	if hasManualUpdate && (*update.ManualExit).IsValid() {
		m, err := validateExitAddr(*update.ManualExit, ec.isSelfFn)
		if err != nil {
			ec.mu.Unlock()
			unlockRS()
			return 0, err
		}
		if _, isBlk := nextBlockedSet[m]; !isBlk {
			nextManual = m
			if !slices.Contains(next.Exits, m) {
				next.Exits = append(next.Exits, m)
			}
		}
	}
	effectiveManualValid := false
	if hasManualUpdate {
		effectiveManualValid = nextManual.IsValid()
	} else if ec.manualExit.IsValid() {
		_, isBlk := nextBlockedSet[ec.manualExit.Unmap()]
		effectiveManualValid = !isBlk && slices.Contains(next.Exits, ec.manualExit)
	}
	explicitActive := update.ActiveExit
	if explicitActive == nil && hasManualUpdate && nextManual.IsValid() {
		explicitActive = &nextManual
	}
	if _, _, err := ec.resolveNextActiveWithBlockedLocked(next.Exits, explicitActive, nextBlockedSet, effectiveManualValid); err != nil {
		ec.mu.Unlock()
		unlockRS()
		return 0, err
	}

	prevBlockedSet := ec.effectiveBlockedSetLocked()
	blockedChanged := !blockedSetsEqual(prevBlockedSet, nextBlockedSet)
	needCompile := !routeSetsEqual(ec.cfg.RouteSets, next.RouteSets) || !exitGroupsEqual(ec.cfg.ExitGroups, next.ExitGroups)
	var compiled []compiledRouteSet
	var reg *routetable.Registry
	var ownsReg bool
	if needCompile {
		routeSetCfgs := cloneExitRouteSets(next.RouteSets)
		exitGroups := cloneExitGroups(next.ExitGroups)
		reg = ec.rtReg
		ownsReg = ec.ownsRTReg
		resolver := ec.assetResolver
		ec.mu.Unlock()

		compiled, reg, ownsReg = ec.buildCompiledRouteSets(routeSetCfgs, exitGroups, nextBlockedSet, reg, ownsReg, resolver)

		ec.mu.Lock()
		if ec.closed {
			ec.mu.Unlock()
			unlockRS()
			releaseCompiledRouteSets(compiled)
			if ownsReg && reg != nil && reg != ec.rtReg {
				reg.Close()
			}
			return 0, nil
		}
		next, err = ec.mergeAndNormalizeUpdateLocked(update)
		if err != nil {
			ec.mu.Unlock()
			unlockRS()
			releaseCompiledRouteSets(compiled)
			return 0, err
		}
		nextLocalBlocked = slices.Clone(ec.localBlockedExits)
		if update.LocalBlockedExits != nil {
			nextLocalBlocked = parsedLocalBlocked
		}
		nextBlockedSet = buildBlockedExitSet(next.BlockedExits, nextLocalBlocked)
		if hasManualUpdate && nextManual.IsValid() && !slices.Contains(next.Exits, nextManual) {
			next.Exits = append(next.Exits, nextManual)
		}
		if hasManualUpdate {
			if _, isBlk := nextBlockedSet[nextManual.Unmap()]; isBlk {
				nextManual = netip.Addr{}
			}
			effectiveManualValid = nextManual.IsValid()
		} else if ec.manualExit.IsValid() {
			_, isBlk := nextBlockedSet[ec.manualExit.Unmap()]
			effectiveManualValid = !isBlk && slices.Contains(next.Exits, ec.manualExit)
		} else {
			effectiveManualValid = false
		}
	}

	nextActive, activeChanged, err := ec.resolveNextActiveWithBlockedLocked(next.Exits, explicitActive, nextBlockedSet, effectiveManualValid)
	if err != nil {
		ec.mu.Unlock()
		unlockRS()
		releaseCompiledRouteSets(compiled)
		return 0, err
	}

	prevActive := ec.activeExit
	_, prevActiveBlocked := nextBlockedSet[prevActive.Unmap()]
	prevConfigured := exitConfiguredSet(ec.cfg.Exits, ec.cfg.ExitGroups)
	nextConfigured := exitConfiguredSet(next.Exits, next.ExitGroups)
	splitRoutesChanged := !slices.Equal(ec.cfg.SplitRoutes, next.SplitRoutes)

	ec.cfg = next
	ec.localBlockedExits = nextLocalBlocked
	ec.pinManualExit = next.PinManualExit
	ec.gen++
	appliedGen := ec.gen
	ec.reconcileAppExitRulesLocked(prevConfigured, nextConfigured)
	if splitRoutesChanged || ec.cachedStaticTable == nil {
		ec.rebuildStaticTableLocked()
	}

	var oldRouteSets []compiledRouteSet
	if needCompile {
		oldRouteSets = ec.cachedRouteSets
		ec.rtReg = reg
		ec.ownsRTReg = ownsReg
		ec.setCompiledRouteSetsLocked(compiled)
	} else if blockedChanged && len(ec.cachedRouteSets) > 0 {
		updated := rebuildCompiledRouteSetCandidates(ec.cachedRouteSets, ec.cfg.RouteSets, ec.cfg.ExitGroups, nextBlockedSet)
		ec.setCompiledRouteSetsLocked(updated)
	}

	if hasManualUpdate {
		ec.manualExit = nextManual
	} else if update.ActiveExit != nil {
		if !(*update.ActiveExit).IsValid() || nextActive != ec.manualExit {
			ec.manualExit = netip.Addr{}
		}
	} else if ec.manualExit.IsValid() && (!slices.Contains(next.Exits, ec.manualExit) || ec.isBlockedLocked(ec.manualExit)) {
		ec.manualExit = netip.Addr{}
	}
	if ec.manualExit.IsValid() && ec.isBlockedLocked(ec.manualExit) {
		ec.manualExit = netip.Addr{}
	}

	if activeChanged {
		ec.activeExit = nextActive
		ec.unhealthyTicks = 0
		ec.lastUnhealthyAt = time.Time{}
		ec.coldSince = time.Time{}
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		if prevActiveBlocked && update.ActiveExit == nil {
			ec.lastSwitchReason = "blocked"
			ec.lastSwitchAt = now
		} else if update.ActiveExit != nil && nextActive.IsValid() {
			if (*update.ActiveExit).IsValid() {
				if update.ManualExit != nil && !(*update.ManualExit).IsValid() {
					ec.lastSwitchReason = "restore"
				} else {
					ec.lastSwitchReason = "manual"
				}
			} else {
				ec.lastSwitchReason = "auto"
			}
			ec.lastSwitchAt = now
		} else if hasManualUpdate && nextManual.IsValid() && nextActive == nextManual {
			ec.lastSwitchReason = "manual"
			ec.lastSwitchAt = now
		}
	}
	ec.publishSnapshotLocked()
	var immediateWarm []netip.Addr
	var warmFn func(netip.Addr)
	if (needCompile || splitRoutesChanged || blockedChanged) && ec.cfg.StandbyWarmupInterval > 0 && ec.warmPeerFn != nil {
		immediateWarm = ec.collectRouteSetAndGroupWarmTargetsLocked()
		warmFn = ec.warmPeerFn
	}
	onChange := ec.onChange
	onRouteChange := ec.onRouteChange
	ec.mu.Unlock()
	unlockRS()

	releaseCompiledRouteSets(oldRouteSets)
	ec.warmPeersNow(immediateWarm, warmFn, now)
	ec.nudgeMonitor()
	if onRouteChange != nil {
		onRouteChange()
	}
	if onChange != nil {
		onChange(ec.Snapshot(now))
	}
	return appliedGen, nil
}

func (ec *exitClient) mergeAndNormalizeUpdateLocked(update ExitClientUpdate) (ExitClientConfig, error) {
	next := ec.cfg
	next.Exits = slices.Clone(ec.cfg.Exits)
	next.BlockedExits = slices.Clone(ec.cfg.BlockedExits)
	next.ExitGroups = cloneExitGroups(ec.cfg.ExitGroups)
	next.SplitRoutes = slices.Clone(ec.cfg.SplitRoutes)
	next.RouteSets = cloneExitRouteSets(ec.cfg.RouteSets)

	if update.DefaultAction != nil {
		act := strings.TrimSpace(*update.DefaultAction)
		next.DefaultAction = act
		next.DefaultEnabled = (act == "exit")
		if update.defaultActionExplicit != nil {
			next.DefaultActionExplicit = *update.defaultActionExplicit
		} else {
			next.DefaultActionExplicit = true
		}
	} else if update.DefaultEnabled != nil {
		next.DefaultEnabled = *update.DefaultEnabled
		if next.DefaultEnabled {
			next.DefaultAction = "exit"
		} else {
			next.DefaultAction = "drop"
		}
		if update.defaultActionExplicit != nil {
			next.DefaultActionExplicit = *update.defaultActionExplicit
		} else {
			next.DefaultActionExplicit = false
		}
	} else if update.defaultActionExplicit != nil {
		next.DefaultActionExplicit = *update.defaultActionExplicit
	}
	if update.Exits != nil {
		next.Exits = slices.Clone(*update.Exits)
	}
	if update.BlockedExits != nil {
		next.BlockedExits = slices.Clone(*update.BlockedExits)
	}
	if update.ExitGroups != nil {
		next.ExitGroups = cloneExitGroups(*update.ExitGroups)
	}
	if update.PinManualExit != nil {
		next.PinManualExit = *update.PinManualExit
	}
	if update.AutoFailover != nil {
		next.AutoFailover = *update.AutoFailover
	}
	if update.AutoFailback != nil {
		next.AutoFailback = *update.AutoFailback
	}
	if update.FailoverInterval != nil {
		next.FailoverInterval = *update.FailoverInterval
	}
	if update.FailoverThreshold != nil {
		next.FailoverThreshold = *update.FailoverThreshold
	}
	if update.StandbyWarmupInterval != nil {
		next.StandbyWarmupInterval = *update.StandbyWarmupInterval
	}
	if update.StandbyWarmupCount != nil {
		next.StandbyWarmupCount = *update.StandbyWarmupCount
	}
	if update.SplitRoutes != nil {
		next.SplitRoutes = slices.Clone(*update.SplitRoutes)
	}
	if update.RouteSets != nil {
		next.RouteSets = cloneExitRouteSets(*update.RouteSets)
	}

	return normalizeExitClientConfig(next, ec.isSelfFn)
}

func (ec *exitClient) inExitPoolLocked(addr netip.Addr) bool {
	if len(ec.exitPool) == 0 {
		return true
	}
	_, ok := ec.exitPool[addr.Unmap()]
	return ok
}

func (ec *exitClient) poolExitsWithBlockedLocked(exits []netip.Addr, blocked map[netip.Addr]struct{}) []netip.Addr {
	if len(ec.exitPool) == 0 {
		return filterUnblockedExits(exits, blocked)
	}
	out := make([]netip.Addr, 0, len(exits)+len(ec.exitPoolOrder))
	seen := make(map[netip.Addr]struct{}, len(ec.exitPool))
	for _, ip := range exits {
		u := ip.Unmap()
		if _, isBlk := blocked[u]; isBlk {
			continue
		}
		if ec.inExitPoolLocked(ip) {
			out = append(out, ip)
			seen[u] = struct{}{}
		}
	}
	for _, ip := range ec.exitPoolOrder {
		u := ip.Unmap()
		if _, isBlk := blocked[u]; isBlk {
			continue
		}
		if _, ok := seen[u]; !ok {
			out = append(out, ip)
			seen[u] = struct{}{}
		}
	}
	return out
}

func (ec *exitClient) poolExitsLocked(exits []netip.Addr) []netip.Addr {
	return ec.poolExitsWithBlockedLocked(exits, ec.effectiveBlockedSetLocked())
}

func (ec *exitClient) pickBestInPoolWithBlockedLocked(exits []netip.Addr, blocked map[netip.Addr]struct{}) netip.Addr {
	pool := ec.poolExitsWithBlockedLocked(exits, blocked)
	if len(pool) == 0 {
		return netip.Addr{}
	}
	if snap := ec.healthSnap.Load(); snap != nil && len(snap.peers) > 0 {
		if cand, ok := bestHealthyCandidate(pool, netip.Addr{}, snap.peers); ok {
			return cand
		}
	}
	return pool[0]
}

func (ec *exitClient) pickBestInPoolLocked(exits []netip.Addr) netip.Addr {
	return ec.pickBestInPoolWithBlockedLocked(exits, ec.effectiveBlockedSetLocked())
}

// SetExitPool restricts automatic exit selection, auto_failover, and
// auto_failback to addrs. An empty slice clears the filter so all exits are
// eligible. Excluded exits remain in Exits and AvailableExits (MobileStatus).
func (ec *exitClient) SetExitPool(addrs []netip.Addr) {
	if ec == nil {
		return
	}
	dedup := make([]netip.Addr, 0, len(addrs))
	pool := make(map[netip.Addr]struct{}, len(addrs))
	for _, raw := range addrs {
		ip, err := validateExitAddr(raw, ec.isSelfFn)
		if err != nil {
			continue
		}
		if _, dup := pool[ip]; dup {
			continue
		}
		pool[ip] = struct{}{}
		dedup = append(dedup, ip)
	}

	now := ec.now()
	ec.mu.Lock()
	ec.exitPool = pool
	ec.exitPoolOrder = dedup
	ec.gen++
	blocked := ec.effectiveBlockedSetLocked()
	unblockedDedup := filterUnblockedExits(dedup, blocked)
	manualValid := ec.manualExit.IsValid() && !ec.isBlockedLocked(ec.manualExit)
	active := ec.activeExit
	activeBlocked := active.IsValid() && ec.isBlockedLocked(active)
	inPool := ec.inExitPoolLocked(active) && !activeBlocked
	needSwitch := (!manualValid && len(pool) > 0 && !inPool) || activeBlocked
	candidates := unblockedDedup
	if len(pool) == 0 && activeBlocked {
		candidates = ec.poolExitsWithBlockedLocked(ec.cfg.Exits, blocked)
	}
	gen := ec.gen
	ec.mu.Unlock()

	if needSwitch {
		health := make(map[netip.Addr]exitPeerHealth, len(candidates))
		for _, ip := range candidates {
			health[ip] = ec.probeFn(ip, now)
		}
		cand, ok := bestHealthyCandidate(candidates, netip.Addr{}, health)
		if !ok && len(candidates) > 0 {
			cand = candidates[0]
		}

		ec.mu.Lock()
		if ec.gen == gen && !ec.isBlockedLocked(cand) {
			curBlocked := ec.activeExit.IsValid() && ec.isBlockedLocked(ec.activeExit)
			if curBlocked || (!ec.manualExit.IsValid() && len(ec.exitPool) > 0 && !ec.inExitPoolLocked(ec.activeExit) && cand.IsValid()) {
				prev := ec.activeExit
				reason := "exit pool updated"
				if curBlocked {
					reason = "blocked"
				}
				ec.switchActiveLocked(cand, reason, now)
				onChange := ec.onChange
				onRouteChange := ec.onRouteChange
				ec.mu.Unlock()

				if prev != cand {
					ec.l.Info("Switched active exit gateway", "from", prev, "to", cand, "reason", reason)
				}
				ec.nudgeMonitor()
				if onRouteChange != nil {
					onRouteChange()
				}
				if onChange != nil {
					onChange(ec.Snapshot(now))
				}
				return
			}
		}
		ec.mu.Unlock()
	}

	ec.nudgeMonitor()
}

func (ec *exitClient) resolveNextActiveWithBlockedLocked(
	exits []netip.Addr,
	explicit *netip.Addr,
	blocked map[netip.Addr]struct{},
	manualValid bool,
) (netip.Addr, bool, error) {
	if explicit != nil {
		ip := *explicit
		if !ip.IsValid() {
			cand := ec.pickBestInPoolWithBlockedLocked(exits, blocked)
			return cand, ec.activeExit != cand, nil
		}
		ip, err := validateExitAddr(ip, ec.isSelfFn)
		if err != nil {
			return netip.Addr{}, false, err
		}
		if _, isBlk := blocked[ip]; isBlk {
			return netip.Addr{}, false, fmt.Errorf("exit %s is blocked", ip)
		}
		return ip, ec.activeExit != ip, nil
	}
	if ec.activeExit.IsValid() && slices.Contains(exits, ec.activeExit) {
		if _, isBlk := blocked[ec.activeExit.Unmap()]; !isBlk {
			if manualValid || ec.inExitPoolLocked(ec.activeExit) {
				return ec.activeExit, false, nil
			}
		}
	}
	cand := ec.pickBestInPoolWithBlockedLocked(exits, blocked)
	return cand, ec.activeExit != cand, nil
}

// SelectActiveExit manually switches the single active exit gateway to ip.
// If ip is not yet in the configured exits list, it is appended so discovered
// mesh exits can be selected directly from the UI without a second call.
func (ec *exitClient) SelectActiveExit(ip netip.Addr) error {
	addr, err := validateExitAddr(ip, ec.isSelfFn)
	if err != nil {
		return err
	}
	now := ec.now()

	ec.mu.Lock()
	if ec.isBlockedLocked(addr) {
		ec.mu.Unlock()
		return fmt.Errorf("exit %s is blocked", addr)
	}
	if !slices.Contains(ec.cfg.Exits, addr) {
		ec.cfg.Exits = append(slices.Clone(ec.cfg.Exits), addr)
	}
	prev := ec.activeExit
	ec.activeExit = addr
	ec.manualExit = addr
	ec.unhealthyTicks = 0
	ec.lastUnhealthyAt = time.Time{}
	ec.coldSince = time.Time{}
	ec.failbackCandidate = netip.Addr{}
	ec.failbackTicks = 0
	ec.gen++
	if prev != addr {
		ec.lastSwitchReason = "manual"
		ec.lastSwitchAt = now
	}
	ec.publishSnapshotLocked()
	onChange := ec.onChange
	onRouteChange := ec.onRouteChange
	ec.mu.Unlock()

	if prev != addr {
		ec.l.Info("Selected active exit gateway", "from", prev, "to", addr, "reason", "manual")
	}
	ec.nudgeMonitor()
	if onRouteChange != nil {
		onRouteChange()
	}
	if onChange != nil {
		onChange(ec.Snapshot(now))
	}
	return nil
}

// Snapshot returns a thread-safe point-in-time snapshot of exitClient settings
// and enriched live views of all configured and mesh-map discovered exit nodes.
func (ec *exitClient) Snapshot(now time.Time) ExitClientSnapshot {
	ec.mu.Lock()
	cfg := ec.cfg
	exits := slices.Clone(cfg.Exits)
	cfgBlocked := slices.Clone(cfg.BlockedExits)
	localBlocked := slices.Clone(ec.localBlockedExits)
	exitGroups := cloneExitGroups(cfg.ExitGroups)
	routes := slices.Clone(cfg.SplitRoutes)
	routeSets := cloneExitRouteSets(cfg.RouteSets)
	active := ec.activeExit
	manual := ec.manualExit
	reason := ec.lastSwitchReason
	switchAt := ec.lastSwitchAt
	pendingSync := ec.pendingSync
	directSuppressed := ec.directSuppressed
	blockingRouteSets := slices.Clone(ec.blockingRouteSets)
	routeSetExits := collectAddrSetSorted(ec.cachedRouteSetExits)
	staticExits := collectAddrSetSorted(ec.cachedStaticExits)
	pinnedVia := slices.Clone(ec.pinnedViaIPs)
	gen := ec.gen
	ec.mu.Unlock()

	var appExits []netip.Addr
	if appSnap := ec.appRulesSnap.Load(); appSnap != nil && len(appSnap.extraExits) > 0 {
		appExits = slices.Clone(appSnap.extraExits)
	}

	if exits == nil {
		exits = []netip.Addr{}
	}
	if routes == nil {
		routes = []ExitSplitRoute{}
	}
	combinedBlocked := mergeBlockedAddrLists(cfgBlocked, localBlocked)
	var manualStr string
	if manual.IsValid() {
		manualStr = manual.String()
	}

	return ExitClientSnapshot{
		DefaultEnabled:        cfg.DefaultEnabled,
		DefaultAction:         cfg.DefaultAction,
		DefaultActionExplicit: cfg.DefaultActionExplicit,
		ActiveExit:            active,
		ManualExit:            manualStr,
		Exits:                 exits,
		BlockedExits:          addrsToOptionalStrings(combinedBlocked),
		ConfigBlockedExits:    addrsToOptionalStrings(cfgBlocked),
		LocalBlockedExits:     addrsToOptionalStrings(localBlocked),
		ExitGroups:            exitGroups,
		AppExits:              appExits,
		AutoFailover:          cfg.AutoFailover,
		AutoFailback:          cfg.AutoFailback,
		FailoverInterval:      cfg.FailoverInterval,
		FailoverThreshold:     cfg.FailoverThreshold,
		StandbyWarmupInterval: cfg.StandbyWarmupInterval,
		StandbyWarmupCount:    cfg.StandbyWarmupCount,
		LastSwitchReason:      reason,
		LastSwitchAt:          switchAt,
		SplitRoutes:           routes,
		RouteSets:             routeSets,
		PendingSync:           pendingSync,
		DirectSuppressed:      directSuppressed,
		BlockingRouteSets:     blockingRouteSets,
		AvailableExits:        ec.buildAvailableExits(exits, cfgBlocked, localBlocked, exitGroups, routeSetExits, staticExits, pinnedVia, appExits, active, now),
		Gen:                   gen,
	}
}

func (ec *exitClient) buildAvailableExits(
	exits []netip.Addr,
	cfgBlocked []netip.Addr,
	localBlocked []netip.Addr,
	exitGroups map[string][]netip.Addr,
	routeSetExits []netip.Addr,
	staticExits []netip.Addr,
	pinnedVia []netip.Addr,
	appExits []netip.Addr,
	active netip.Addr,
	now time.Time,
) []ExitNodeView {
	discovered := ec.mapFn(now)
	mapByIP := make(map[netip.Addr]exitNatMapNode, len(discovered))
	for _, n := range discovered {
		if !n.VPNAddr.IsValid() || (ec.isSelfFn != nil && ec.isSelfFn(n.VPNAddr)) {
			continue
		}
		mapByIP[n.VPNAddr.Unmap()] = n
	}

	cfgBlockedSet := buildBlockedExitSet(cfgBlocked, nil)
	localBlockedSet := buildBlockedExitSet(nil, localBlocked)

	healthSnap := ec.healthSnap.Load()
	seen := make(map[netip.Addr]struct{}, len(exits)+len(cfgBlocked)+len(localBlocked)+len(routeSetExits)+len(staticExits)+len(pinnedVia)+len(appExits)+len(mapByIP))
	out := make([]ExitNodeView, 0, len(exits)+len(cfgBlocked)+len(localBlocked)+len(routeSetExits)+len(staticExits)+len(pinnedVia)+len(appExits)+len(mapByIP))

	appendView := func(ip netip.Addr, configured bool) {
		if !ip.IsValid() {
			return
		}
		ip = ip.Unmap()
		if _, dup := seen[ip]; dup {
			return
		}
		seen[ip] = struct{}{}
		mn, isMap := mapByIP[ip]
		h := ec.probeFn(ip, now)
		name := h.Name
		if name == "" {
			name = mn.Name
		}
		healthy := h.isHealthy()
		if healthy && !h.HasTunnel && healthSnap != nil {
			if sh, ok := healthSnap.peers[ip]; ok && !sh.isHealthy() {
				healthy = false
			}
		}
		_, isCfgBlocked := cfgBlockedSet[ip]
		_, isLocalBlocked := localBlockedSet[ip]
		out = append(out, ExitNodeView{
			VPNIP:           ip,
			Name:            name,
			Active:          ip == active,
			Configured:      configured,
			Discovered:      isMap,
			Blocked:         isCfgBlocked || isLocalBlocked,
			BlockedByConfig: isCfgBlocked,
			Direct:          h.Direct,
			Uplink:          h.Uplink,
			Via:             h.Via,
			Chain:           h.Chain,
			RTTMs:           h.RTTMs,
			LossPct:         h.LossPct,
			BulkState:       h.BulkState,
			LowMTU:          mn.LowMTU,
			AmRelay:         mn.AmRelay,
			AgeS:            mn.AgeS,
			HasTunnel:       h.HasTunnel,
			Healthy:         healthy,
		})
	}

	for _, ip := range exits {
		appendView(ip, true)
	}
	if active.IsValid() {
		appendView(active, false)
	}
	if len(exitGroups) > 0 {
		names := make([]string, 0, len(exitGroups))
		for name := range exitGroups {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			for _, ip := range exitGroups[name] {
				appendView(ip, true)
			}
		}
	}
	for _, ip := range routeSetExits {
		appendView(ip, true)
	}
	for _, ip := range staticExits {
		appendView(ip, true)
	}
	for _, ip := range pinnedVia {
		appendView(ip, true)
	}
	for _, ip := range appExits {
		appendView(ip, false)
	}
	for _, ip := range cfgBlocked {
		appendView(ip, true)
	}
	for _, ip := range localBlocked {
		appendView(ip, false)
	}
	extra := make([]netip.Addr, 0, len(mapByIP))
	for ip := range mapByIP {
		if _, dup := seen[ip]; !dup {
			extra = append(extra, ip)
		}
	}
	slices.SortFunc(extra, netip.Addr.Compare)
	for _, ip := range extra {
		appendView(ip, false)
	}
	return out
}

// Status returns a compact /status.json representation when exit_client is
// configured (default enabled, explicit default_action, exits listed, exit groups,
// split routes, route sets, or blocked exits configured), or nil when idle.
func (ec *exitClient) Status(now time.Time) *statusExitClient {
	if ec == nil {
		return nil
	}
	snap := ec.Snapshot(now)
	if !snap.DefaultEnabled && !snap.DefaultActionExplicit && snap.DefaultAction != "direct" && len(snap.Exits) == 0 && len(snap.ExitGroups) == 0 && len(snap.SplitRoutes) == 0 && len(snap.RouteSets) == 0 && len(snap.BlockedExits) == 0 && !snap.ActiveExit.IsValid() {
		return nil
	}
	exitStrs := make([]string, len(snap.Exits))
	for i, ip := range snap.Exits {
		exitStrs[i] = ip.String()
	}
	st := &statusExitClient{
		DefaultEnabled:        snap.DefaultEnabled,
		DefaultAction:         snap.DefaultAction,
		DefaultActionExplicit: snap.DefaultActionExplicit,
		ManualExit:            snap.ManualExit,
		Exits:                 exitStrs,
		BlockedExits:          snap.BlockedExits,
		ConfigBlockedExits:    snap.ConfigBlockedExits,
		LocalBlockedExits:     snap.LocalBlockedExits,
		ExitGroups:            snap.ExitGroups,
		AutoFailover:          snap.AutoFailover,
		AutoFailback:          snap.AutoFailback,
		LastSwitchReason:      snap.LastSwitchReason,
		SplitRoutes:           snap.SplitRoutes,
		RouteSets:             snap.RouteSets,
		PendingSync:           snap.PendingSync,
		DirectSuppressed:      snap.DirectSuppressed,
		BlockingRouteSets:     snap.BlockingRouteSets,
		AvailableExits:        snap.AvailableExits,
	}
	if snap.ActiveExit.IsValid() {
		st.ActiveExit = snap.ActiveExit.String()
	}
	if !snap.LastSwitchAt.IsZero() {
		st.LastSwitchAt = snap.LastSwitchAt.UTC().Format(time.RFC3339)
	}
	return st
}

// Start launches the Active-Standby health monitor goroutine. It is idempotent
// and exits cleanly when ctx is canceled or Close is called.
func (ec *exitClient) Start(ctx context.Context) {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	if ec.started || ec.closed {
		ec.mu.Unlock()
		return
	}
	ec.started = true
	ec.wg.Add(1)
	var ownedReg *routetable.Registry
	if ec.ownsRTReg && ec.rtReg != nil {
		ownedReg = ec.rtReg
	}
	ec.mu.Unlock()

	if ownedReg != nil {
		ownedReg.Start(ctx)
	}
	go ec.monitorLoop(ctx)
}

// Close stops the health monitor goroutine, releases route set handles,
// closes any internally owned routetable.Registry, and waits for exit.
func (ec *exitClient) Close() error {
	if ec == nil {
		return nil
	}
	ec.routeSetMu.Lock()
	ec.mu.Lock()
	if !ec.closed {
		ec.closed = true
		close(ec.stopCh)
	}
	oldSets := ec.cachedRouteSets
	ec.cachedRouteSets = nil
	var ownedReg *routetable.Registry
	if ec.ownsRTReg && ec.rtReg != nil {
		ownedReg = ec.rtReg
		ec.rtReg = nil
		ec.ownsRTReg = false
	}
	ec.mu.Unlock()
	ec.routeSetMu.Unlock()

	ec.wg.Wait()
	releaseCompiledRouteSets(oldSets)
	if ownedReg != nil {
		ownedReg.Close()
	}
	return nil
}

func (ec *exitClient) hasMonitoredExitsLocked(appExits []netip.Addr) bool {
	if len(ec.cachedRouteSetExits) > 0 || len(ec.cachedStaticExits) > 0 || len(ec.pinnedViaIPs) > 0 || len(appExits) > 0 {
		return true
	}
	for _, grp := range ec.cfg.ExitGroups {
		if len(grp) > 0 {
			return true
		}
	}
	if isDefaultActionActive(ec.cfg.DefaultAction) && (len(ec.cfg.Exits) > 0 || len(ec.exitPool) > 0 || ec.activeExit.IsValid()) {
		return true
	}
	return false
}

func (ec *exitClient) monitorSchedule() (interval, warmup time.Duration, active bool) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	appSnap := ec.appRulesSnap.Load()
	var appExits []netip.Addr
	if appSnap != nil {
		appExits = appSnap.extraExits
	}
	if !ec.hasMonitoredExitsLocked(appExits) {
		return 0, 0, false
	}
	return ec.cfg.FailoverInterval, ec.cfg.StandbyWarmupInterval, true
}

func (ec *exitClient) nudgeMonitor() {
	select {
	case ec.wakeCh <- struct{}{}:
	default:
	}
}

// NotifyRebind opens a grace window and clears transient degradation counters
// and per-peer cold timers so temporary UDP/relay drops during Wi-Fi/cellular
// roaming do not trigger an unwanted exit failover.
// Lock order: probeMu -> mu.
func (ec *exitClient) NotifyRebind() {
	if ec == nil {
		return
	}
	now := ec.now()
	ec.probeMu.Lock()
	ec.mu.Lock()
	grace := ec.rebindGraceDuration
	if grace <= 0 {
		grace = defaultExitRebindGrace
	}
	ec.rebindAt = now
	ec.rebindGraceUntil = now.Add(grace)
	ec.unhealthyTicks = 0
	ec.lastUnhealthyAt = time.Time{}
	ec.coldSince = time.Time{}
	ec.failbackCandidate = netip.Addr{}
	ec.failbackTicks = 0
	ec.mu.Unlock()

	for ip, st := range ec.peerCold {
		st.coldSince = time.Time{}
		ec.peerCold[ip] = st
	}
	ec.healthSnap.Store(nil)
	ec.probeMu.Unlock()

	ec.nudgeMonitor()
}

// NotifyPeerDegraded wakes the failover monitor immediately when the active exit
// or any exit referenced by exits, exit_groups, split_routes, route_sets, or
// AppExitRules enters pendingDeletion or fails a 32KB bulk probe, avoiding
// waiting for the next failover_interval tick.
func (ec *exitClient) NotifyPeerDegraded(vpnIP netip.Addr) {
	if ec == nil || !vpnIP.IsValid() {
		return
	}
	ip := vpnIP.Unmap()
	relevant := false
	var snap *exitRouteSnapshot
	if snap = ec.routeSnap.Load(); snap != nil {
		if _, isBlk := snap.blocked[ip]; !isBlk && snap.activeExit == ip {
			relevant = true
		} else if _, ok := snap.exits[ip]; ok {
			relevant = true
		}
	}
	if !relevant {
		if appSnap := ec.appRulesSnap.Load(); appSnap != nil {
			if _, ok := appSnap.extraSet[ip]; ok {
				if snap == nil {
					relevant = true
				} else if _, isBlk := snap.blocked[ip]; !isBlk {
					relevant = true
				}
			}
		}
	}
	if !relevant {
		return
	}
	select {
	case ec.degradedCh <- struct{}{}:
	default:
	}
}

func stopExitTimer(t **time.Timer) {
	if *t == nil {
		return
	}
	if !(*t).Stop() {
		select {
		case <-(*t).C:
		default:
		}
	}
	*t = nil
}

func (ec *exitClient) monitorLoop(ctx context.Context) {
	defer ec.wg.Done()
	var failoverTimer, warmupTimer *time.Timer
	var curFailoverInterval, curWarmupInterval time.Duration
	didInitialWarmup := false
	defer stopExitTimer(&failoverTimer)
	defer stopExitTimer(&warmupTimer)

	for {
		interval, warmupInterval, active := ec.monitorSchedule()
		if !active {
			stopExitTimer(&failoverTimer)
			stopExitTimer(&warmupTimer)
			curFailoverInterval = 0
			curWarmupInterval = 0
			didInitialWarmup = false
			select {
			case <-ctx.Done():
				return
			case <-ec.stopCh:
				return
			case <-ec.wakeCh:
				continue
			case <-ec.degradedCh:
				continue
			}
		}
		if !didInitialWarmup && warmupInterval > 0 && ec.warmPeerFn != nil {
			didInitialWarmup = true
			ec.warmImmediateRouteSetPeers()
		}
		if failoverTimer == nil || curFailoverInterval != interval {
			stopExitTimer(&failoverTimer)
			failoverTimer = time.NewTimer(interval)
			curFailoverInterval = interval
		}
		if warmupInterval > 0 && ec.warmPeerFn != nil {
			if warmupTimer == nil || curWarmupInterval != warmupInterval {
				stopExitTimer(&warmupTimer)
				warmupTimer = time.NewTimer(warmupInterval)
				curWarmupInterval = warmupInterval
			}
		} else {
			stopExitTimer(&warmupTimer)
			curWarmupInterval = 0
		}

		var warmupC <-chan time.Time
		if warmupTimer != nil {
			warmupC = warmupTimer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-ec.stopCh:
			return
		case <-ec.wakeCh:
			stopExitTimer(&failoverTimer)
			continue
		case <-ec.degradedCh:
			stopExitTimer(&failoverTimer)
			ec.evaluateFailover(ec.now())
		case <-failoverTimer.C:
			failoverTimer = nil
			ec.evaluateFailover(ec.now())
		case <-warmupC:
			warmupTimer = nil
			ec.warmStandbyExits()
		}
	}
}

func (ec *exitClient) collectRouteSetAndGroupWarmTargetsLocked() []netip.Addr {
	blocked := ec.effectiveBlockedSetLocked()
	seen := make(map[netip.Addr]struct{}, maxExitRouteSetWarmupCount)
	targets := make([]netip.Addr, 0, min(maxExitRouteSetWarmupCount, len(ec.cachedRouteSetExits)+len(ec.cachedStaticExits)+len(ec.pinnedViaIPs)))
	add := func(raw netip.Addr, allowBlocked bool) bool {
		if len(targets) >= maxExitRouteSetWarmupCount {
			return false
		}
		if !raw.IsValid() {
			return true
		}
		ip := raw.Unmap()
		if !allowBlocked {
			if _, isBlk := blocked[ip]; isBlk {
				return true
			}
		}
		if _, dup := seen[ip]; dup {
			return true
		}
		seen[ip] = struct{}{}
		targets = append(targets, ip)
		return len(targets) < maxExitRouteSetWarmupCount
	}

	for i := range ec.cachedRouteSets {
		for _, ip := range ec.cachedRouteSets[i].candidates {
			if !add(ip, false) {
				return targets
			}
		}
	}
	if len(ec.cfg.ExitGroups) > 0 {
		names := make([]string, 0, len(ec.cfg.ExitGroups))
		for name := range ec.cfg.ExitGroups {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			for _, ip := range ec.cfg.ExitGroups[name] {
				if !add(ip, false) {
					return targets
				}
			}
		}
	}
	for _, ip := range collectAddrSetSorted(ec.cachedStaticExits) {
		if !add(ip, true) {
			return targets
		}
	}
	for _, ip := range ec.pinnedViaIPs {
		if !add(ip, true) {
			return targets
		}
	}
	return targets
}

func (ec *exitClient) markPeersAttempted(peers []netip.Addr, now time.Time) {
	if len(peers) == 0 {
		return
	}
	ec.probeMu.Lock()
	if ec.peerCold == nil {
		ec.peerCold = make(map[netip.Addr]peerColdState, len(peers))
	}
	for _, raw := range peers {
		if !raw.IsValid() {
			continue
		}
		ip := raw.Unmap()
		st := ec.peerCold[ip]
		st.attempted = true
		if st.coldSince.IsZero() && !st.hadTunnel {
			st.coldSince = now
		}
		ec.peerCold[ip] = st
	}
	ec.probeMu.Unlock()
}

func (ec *exitClient) warmPeersNow(targets []netip.Addr, warmFn func(netip.Addr), now time.Time) {
	if len(targets) == 0 || warmFn == nil {
		return
	}
	ec.markPeersAttempted(targets, now)
	for _, ip := range targets {
		warmFn(ip)
	}
}

func (ec *exitClient) warmImmediateRouteSetPeers() {
	ec.mu.Lock()
	if ec.closed || ec.cfg.StandbyWarmupInterval <= 0 || ec.warmPeerFn == nil {
		ec.mu.Unlock()
		return
	}
	targets := ec.collectRouteSetAndGroupWarmTargetsLocked()
	warmFn := ec.warmPeerFn
	ec.mu.Unlock()

	ec.warmPeersNow(targets, warmFn, ec.now())
}

// warmStandbyExits sends a lightweight probe to the top standby exits, all
// exits referenced by active per-app rules, and configured route-set/group/
// static exits (including candidates[0], capped at 32) so their tunnels and
// path_probe stats remain warm and failover requires zero handshake RTT.
func (ec *exitClient) warmStandbyExits() {
	ec.mu.Lock()
	appSnap := ec.appRulesSnap.Load()
	var appExits []netip.Addr
	if appSnap != nil {
		appExits = appSnap.extraExits
	}
	if ec.cfg.StandbyWarmupInterval <= 0 || ec.warmPeerFn == nil {
		ec.mu.Unlock()
		return
	}
	blocked := ec.effectiveBlockedSetLocked()
	unblockedExits := filterUnblockedExits(ec.cfg.Exits, blocked)
	hasGlobalStandby := ec.cfg.DefaultAction == "exit" && ec.cfg.AutoFailover && len(unblockedExits) >= 2 && ec.cfg.StandbyWarmupCount > 0
	routeSetTargets := ec.collectRouteSetAndGroupWarmTargetsLocked()
	if !hasGlobalStandby && len(appExits) == 0 && len(routeSetTargets) == 0 {
		ec.mu.Unlock()
		return
	}
	seen := make(map[netip.Addr]struct{}, len(unblockedExits)+len(appExits)+len(routeSetTargets))
	var targets []netip.Addr
	if hasGlobalStandby {
		limit := min(ec.cfg.StandbyWarmupCount, len(unblockedExits)-1)
		targets = make([]netip.Addr, 0, limit+len(appExits)+len(routeSetTargets))
		for _, ip := range unblockedExits {
			if ip == ec.activeExit {
				continue
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			targets = append(targets, ip)
			if len(targets) >= limit {
				break
			}
		}
	}
	for _, ip := range appExits {
		if _, isBlk := blocked[ip.Unmap()]; isBlk {
			continue
		}
		if ec.cfg.DefaultAction == "exit" && ip == ec.activeExit {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		targets = append(targets, ip)
	}
	for _, ip := range routeSetTargets {
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		targets = append(targets, ip)
	}
	warmFn := ec.warmPeerFn
	ec.mu.Unlock()

	ec.warmPeersNow(targets, warmFn, ec.now())
}

func collectAddrSetSorted(m map[netip.Addr]struct{}) []netip.Addr {
	if len(m) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(m))
	for ip := range m {
		if ip.IsValid() {
			out = append(out, ip.Unmap())
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

func collectExitGroupPeersLocked(groups map[string][]netip.Addr, blocked map[netip.Addr]struct{}) (peers []netip.Addr, candidateSlices [][]netip.Addr) {
	if len(groups) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	slices.Sort(names)
	candidateSlices = make([][]netip.Addr, 0, len(names))
	for _, name := range names {
		grp := filterUnblockedExits(groups[name], blocked)
		if len(grp) == 0 {
			continue
		}
		candidateSlices = append(candidateSlices, slices.Clone(grp))
		peers = append(peers, grp...)
	}
	return peers, candidateSlices
}

func collectRouteSetPeersLocked(sets []compiledRouteSet, exitSet map[netip.Addr]struct{}, blocked map[netip.Addr]struct{}) (peers []netip.Addr, candidateSlices [][]netip.Addr) {
	peers = filterUnblockedExits(collectAddrSetSorted(exitSet), blocked)
	if len(sets) == 0 {
		return peers, nil
	}
	candidateSlices = make([][]netip.Addr, 0, len(sets))
	for i := range sets {
		cands := filterUnblockedExits(sets[i].candidates, blocked)
		if len(cands) > 0 {
			candidateSlices = append(candidateSlices, slices.Clone(cands))
		}
	}
	return peers, candidateSlices
}

// probeAndTrackColdLocked probes ip and updates per-peer cold failover timers.
// Caller must hold ec.probeMu (and MUST NOT hold ec.mu).
func (ec *exitClient) probeAndTrackColdLocked(ip netip.Addr, now time.Time, coldGrace time.Duration, inRebindGrace bool) exitPeerHealth {
	h := ec.probeFn(ip, now)
	if ec.peerCold == nil {
		ec.peerCold = make(map[netip.Addr]peerColdState)
	}
	st := ec.peerCold[ip]
	if h.HasTunnel {
		st.hadTunnel = true
		st.attempted = true
		st.coldSince = time.Time{}
		h.ColdUnhealthy = false
	} else {
		if st.hadTunnel || h.HasPendingHandshake {
			st.attempted = true
			st.hadTunnel = false
		}
		if inRebindGrace {
			st.coldSince = time.Time{}
			h.ColdUnhealthy = false
		} else if st.attempted {
			if st.coldSince.IsZero() {
				st.coldSince = now
			}
			if now.Sub(st.coldSince) >= coldGrace {
				h.ColdUnhealthy = true
			}
		}
	}
	ec.peerCold[ip] = st
	return h
}

// evaluateFailover performs one synchronous Active-Standby health check cycle
// and refreshes the atomic peer health snapshot used by route_sets and per-app
// routing. Lock order: probeMu -> mu.
// Safe to call directly in deterministic unit tests without sleeping.
func (ec *exitClient) evaluateFailover(now time.Time) {
	ec.probeMu.Lock()

	ec.mu.Lock()
	appSnap := ec.appRulesSnap.Load()
	var appExits []netip.Addr
	if appSnap != nil {
		appExits = appSnap.extraExits
	}
	if !ec.hasMonitoredExitsLocked(appExits) {
		ec.unhealthyTicks = 0
		ec.lastUnhealthyAt = time.Time{}
		ec.coldSince = time.Time{}
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		ec.mu.Unlock()
		ec.probeMu.Unlock()
		return
	}
	blocked := ec.effectiveBlockedSetLocked()
	globalFailover := ec.cfg.DefaultAction == "exit" && ec.cfg.AutoFailover && (len(ec.cfg.Exits) >= 2 || len(ec.poolExitsLocked(ec.cfg.Exits)) >= 2)
	exits := filterUnblockedExits(ec.cfg.Exits, blocked)
	poolOrder := filterUnblockedExits(ec.exitPoolOrder, blocked)
	groupExits, groupSlices := collectExitGroupPeersLocked(ec.cfg.ExitGroups, blocked)
	routeSetExits, routeSetSlices := collectRouteSetPeersLocked(ec.cachedRouteSets, ec.cachedRouteSetExits, blocked)
	staticExits := collectAddrSetSorted(ec.cachedStaticExits)
	pinnedVia := slices.Clone(ec.pinnedViaIPs)
	active := ec.activeExit
	gen := ec.gen
	coldGrace := ec.coldGraceLocked()
	rebindGraceUntil := ec.rebindGraceUntil
	warmFn := ec.warmPeerFn
	ec.mu.Unlock()

	inRebindGrace := !rebindGraceUntil.IsZero() && now.Before(rebindGraceUntil)

	health := make(map[netip.Addr]exitPeerHealth, len(exits)+len(poolOrder)+len(groupExits)+len(routeSetExits)+len(staticExits)+len(pinnedVia)+len(appExits)+1)
	probePeer := func(raw netip.Addr) {
		if !raw.IsValid() {
			return
		}
		ip := raw.Unmap()
		if _, ok := health[ip]; ok {
			return
		}
		health[ip] = ec.probeAndTrackColdLocked(ip, now, coldGrace, inRebindGrace)
	}

	probePeer(active)
	for _, ip := range exits {
		probePeer(ip)
	}
	for _, ip := range poolOrder {
		probePeer(ip)
	}
	for _, ip := range groupExits {
		probePeer(ip)
	}
	for _, ip := range routeSetExits {
		probePeer(ip)
	}
	for _, ip := range staticExits {
		probePeer(ip)
	}
	for _, ip := range pinnedVia {
		probePeer(ip)
	}
	for _, ip := range appExits {
		if _, isBlk := blocked[ip.Unmap()]; isBlk {
			continue
		}
		probePeer(ip)
	}
	latestAppSnap := ec.appRulesSnap.Load()
	if latestAppSnap != nil {
		for _, ip := range latestAppSnap.extraExits {
			if _, isBlk := blocked[ip.Unmap()]; isBlk {
				continue
			}
			probePeer(ip)
		}
	}

	// On-demand chained warmup: when a candidate list has unhealthy predecessors
	// (candidates[0..k-1] unhealthy) followed by a cold unattempted candidate[k],
	// warm candidate[k] outside locks and start its coldSince timer so chained
	// eu1 -> eu2 -> eu3 failover works even when standby_warmup_interval == 0.
	var onDemandWarm []netip.Addr
	if warmFn != nil {
		warmSeen := make(map[netip.Addr]struct{})
		checkCandidates := func(cands []netip.Addr) {
			for idx, raw := range cands {
				if !raw.IsValid() {
					continue
				}
				ip := raw.Unmap()
				h := health[ip]
				if !h.isHealthy() {
					continue
				}
				if idx > 0 && !h.HasTunnel {
					st := ec.peerCold[ip]
					if !st.attempted {
						if _, dup := warmSeen[ip]; !dup {
							warmSeen[ip] = struct{}{}
							onDemandWarm = append(onDemandWarm, ip)
							st.attempted = true
							if st.coldSince.IsZero() && !inRebindGrace {
								st.coldSince = now
							}
							if ec.peerCold == nil {
								ec.peerCold = make(map[netip.Addr]peerColdState)
							}
							ec.peerCold[ip] = st
						}
					}
				}
				break
			}
		}
		for _, cands := range routeSetSlices {
			checkCandidates(cands)
		}
		for _, cands := range groupSlices {
			checkCandidates(cands)
		}
		if latestAppSnap != nil {
			for _, rule := range latestAppSnap.rules {
				checkCandidates(filterUnblockedExits(rule.Exits, blocked))
			}
		}
	}

	ec.healthSnap.Store(&exitHealthSnapshot{peers: health})
	ec.probeMu.Unlock()

	for _, ip := range onDemandWarm {
		warmFn(ip)
	}

	if !globalFailover {
		return
	}

	ec.mu.Lock()
	if ec.gen != gen || ec.cfg.DefaultAction != "exit" || !ec.cfg.AutoFailover || (len(ec.cfg.Exits) < 2 && len(ec.poolExitsLocked(ec.cfg.Exits)) < 2) {
		ec.mu.Unlock()
		return
	}
	switched, from, to, reason := ec.applyFailoverLocked(now, health)
	onChange := ec.onChange
	onRouteChange := ec.onRouteChange
	ec.mu.Unlock()

	if switched {
		ec.l.Info("Switched active exit gateway", "from", from, "to", to, "reason", reason)
		if onRouteChange != nil {
			onRouteChange()
		}
		if onChange != nil {
			onChange(ec.Snapshot(now))
		}
	}
}

func (ec *exitClient) coldGraceLocked() time.Duration {
	return max(minExitColdGrace, time.Duration(ec.cfg.FailoverThreshold)*ec.cfg.FailoverInterval)
}

func (ec *exitClient) applyFailoverLocked(now time.Time, health map[netip.Addr]exitPeerHealth) (switched bool, from, to netip.Addr, reason string) {
	if ec.manualExit.IsValid() && ec.isBlockedLocked(ec.manualExit) {
		ec.manualExit = netip.Addr{}
	}
	active := ec.activeExit
	if ec.pinManualExit && ec.manualExit.IsValid() {
		ec.unhealthyTicks = 0
		ec.lastUnhealthyAt = time.Time{}
		ec.coldSince = time.Time{}
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		if ec.activeExit != ec.manualExit {
			ec.activeExit = ec.manualExit
			ec.publishSnapshotLocked()
		}
		return false, netip.Addr{}, netip.Addr{}, ""
	}
	poolExits := ec.poolExitsLocked(ec.cfg.Exits)
	if active.IsValid() && ec.isBlockedLocked(active) {
		cand, ok := bestHealthyCandidate(poolExits, active, health)
		if !ok && len(poolExits) > 0 {
			cand = poolExits[0]
		}
		reason = "blocked"
		ec.switchActiveLocked(cand, reason, now)
		return true, active, cand, reason
	}
	if !active.IsValid() {
		if len(poolExits) == 0 {
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		cand, ok := bestHealthyCandidate(poolExits, netip.Addr{}, health)
		if !ok {
			cand = poolExits[0]
		}
		reason = fmt.Sprintf("auto: %s selected", cand)
		ec.switchActiveLocked(cand, reason, now)
		return true, netip.Addr{}, cand, reason
	}
	if !ec.manualExit.IsValid() && len(ec.exitPool) > 0 && !ec.inExitPoolLocked(active) && len(poolExits) > 0 {
		cand, ok := bestHealthyCandidate(poolExits, netip.Addr{}, health)
		if !ok {
			cand = poolExits[0]
		}
		reason = "exit pool updated"
		ec.switchActiveLocked(cand, reason, now)
		return true, active, cand, reason
	}
	activeHealth := health[active]
	if !ec.rebindGraceUntil.IsZero() {
		earlyClear := !ec.rebindAt.IsZero() &&
			activeHealth.LastProbeAt.After(ec.rebindAt) &&
			(activeHealth.isHealthy() || activeHealth.LossPct >= 100)
		if !earlyClear && now.Before(ec.rebindGraceUntil) {
			ec.unhealthyTicks = 0
			ec.lastUnhealthyAt = time.Time{}
			ec.coldSince = time.Time{}
			ec.failbackCandidate = netip.Addr{}
			ec.failbackTicks = 0
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		ec.rebindGraceUntil = time.Time{}
	}
	threshold := ec.cfg.FailoverThreshold

	activeHealthy := activeHealth.isHealthy()
	if !activeHealth.HasTunnel {
		if ec.coldSince.IsZero() {
			ec.coldSince = now
		}
		if now.Sub(ec.coldSince) >= ec.coldGraceLocked() {
			activeHealthy = false
		}
	} else {
		ec.coldSince = time.Time{}
	}

	if !activeHealthy {
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		minSpacing := ec.cfg.FailoverInterval / 2
		if ec.unhealthyTicks == 0 || ec.lastUnhealthyAt.IsZero() || now.Sub(ec.lastUnhealthyAt) >= minSpacing {
			ec.unhealthyTicks++
			ec.lastUnhealthyAt = now
		}
		if ec.unhealthyTicks < threshold {
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		cand, ok := bestHealthyCandidate(poolExits, active, health)
		if !ok {
			ec.unhealthyTicks = threshold
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		reason = fmt.Sprintf("failover: %s %s", active, failoverReasonDetail(activeHealth))
		ec.switchActiveLocked(cand, reason, now)
		return true, active, cand, reason
	}

	ec.unhealthyTicks = 0
	ec.lastUnhealthyAt = time.Time{}
	if !ec.cfg.AutoFailback {
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		return false, netip.Addr{}, netip.Addr{}, ""
	}

	var cand netip.Addr
	var ok bool
	if ec.manualExit.IsValid() {
		if active == ec.manualExit {
			ec.failbackCandidate = netip.Addr{}
			ec.failbackTicks = 0
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		if slices.Contains(ec.cfg.Exits, ec.manualExit) && !ec.isBlockedLocked(ec.manualExit) && health[ec.manualExit].isHealthy() {
			cand = ec.manualExit
			ok = true
		}
	} else {
		cand, ok = bestFailbackCandidate(poolExits, active, activeHealth, health)
	}
	if !ok {
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		return false, netip.Addr{}, netip.Addr{}, ""
	}
	if cand == ec.failbackCandidate {
		ec.failbackTicks++
	} else {
		ec.failbackCandidate = cand
		ec.failbackTicks = 1
	}
	if ec.failbackTicks < threshold {
		return false, netip.Addr{}, netip.Addr{}, ""
	}
	candHealth := health[cand]
	if cand == ec.manualExit {
		reason = fmt.Sprintf("failback: %s healthy (manual)", cand)
	} else if activeHealth.hasMeasuredRTT() && candHealth.hasMeasuredRTT() {
		reason = fmt.Sprintf("failback: %s healthy (%.1fms vs %.1fms)", cand, candHealth.RTTMs, activeHealth.RTTMs)
	} else {
		reason = fmt.Sprintf("failback: %s healthy", cand)
	}
	ec.switchActiveLocked(cand, reason, now)
	return true, active, cand, reason
}

func (ec *exitClient) switchActiveLocked(next netip.Addr, reason string, now time.Time) {
	if ec.activeExit != next {
		ec.gen++
	}
	ec.activeExit = next
	ec.unhealthyTicks = 0
	ec.lastUnhealthyAt = time.Time{}
	ec.coldSince = time.Time{}
	ec.failbackCandidate = netip.Addr{}
	ec.failbackTicks = 0
	ec.lastSwitchReason = reason
	ec.lastSwitchAt = now
	ec.publishSnapshotLocked()
}

// bestHealthyCandidate picks the best healthy exit != skip from exits using
// strict 3-tier priority:
//  1. Healthy warm exits with measured RTT (HasTunnel && RTTMs > 0): lowest RTT
//     wins, preserving configured exits order on ties.
//  2. Healthy warm exits without measured RTT yet (HasTunnel == true): first in
//     configured exits order.
//  3. Healthy cold exits (HasTunnel == false) as a last resort: first in
//     configured exits order.
func bestHealthyCandidate(exits []netip.Addr, skip netip.Addr, health map[netip.Addr]exitPeerHealth) (netip.Addr, bool) {
	var bestMeasured, firstWarmUnmeasured, firstCold netip.Addr
	var bestRTT float64
	var haveMeasured, haveWarmUnmeasured, haveCold bool

	for _, ip := range exits {
		if ip == skip {
			continue
		}
		h := health[ip]
		if !h.isHealthy() {
			continue
		}
		if h.hasMeasuredRTT() {
			if !haveMeasured || h.RTTMs < bestRTT {
				bestMeasured = ip
				bestRTT = h.RTTMs
				haveMeasured = true
			}
			continue
		}
		if h.HasTunnel {
			if !haveWarmUnmeasured {
				firstWarmUnmeasured = ip
				haveWarmUnmeasured = true
			}
			continue
		}
		if !haveCold {
			firstCold = ip
			haveCold = true
		}
	}
	if haveMeasured {
		return bestMeasured, true
	}
	if haveWarmUnmeasured {
		return firstWarmUnmeasured, true
	}
	if haveCold {
		return firstCold, true
	}
	return netip.Addr{}, false
}

// bestFailbackCandidate picks a better healthy candidate when auto_failback is
// enabled in automatic mode. A candidate qualifies if:
//   - it has higher priority in exits than active and beats active's RTT with
//     hysteresis (candRTT + 5ms <= activeRTT OR candRTT <= activeRTT * 0.85),
//     or active has no measured RTT yet, OR
//   - both candidate and active have measured RTT and the candidate is faster
//     beyond hysteresis: candRTT + max(10ms, activeRTT/5) < activeRTT.
//
// Among qualifying candidates, measured exits with lowest RTT win (tie-break by
// configured exits order), falling back to unmeasured candidates in order.
func bestFailbackCandidate(exits []netip.Addr, active netip.Addr, activeHealth exitPeerHealth, health map[netip.Addr]exitPeerHealth) (netip.Addr, bool) {
	activeIdx := slices.Index(exits, active)
	activeMeasured := activeHealth.hasMeasuredRTT()

	var bestMeasured, firstUnmeasured netip.Addr
	var bestRTT float64
	var haveMeasured, haveUnmeasured bool

	for i, ip := range exits {
		if ip == active {
			continue
		}
		h := health[ip]
		if !h.isHealthy() {
			continue
		}
		higherPriority := i < activeIdx
		candMeasured := h.hasMeasuredRTT()

		qualifies := false
		if activeIdx < 0 {
			qualifies = true
		} else if candMeasured && activeMeasured {
			if higherPriority {
				margin := max(failbackHigherPriorityMinRTTImproveMs, activeHealth.RTTMs*failbackHigherPriorityMinRTTFraction)
				if h.RTTMs+margin <= activeHealth.RTTMs {
					qualifies = true
				}
			} else {
				margin := max(failbackMinRTTImproveMs, activeHealth.RTTMs*failbackMinRTTFraction)
				if h.RTTMs+margin < activeHealth.RTTMs {
					qualifies = true
				}
			}
		} else if higherPriority && !activeMeasured {
			qualifies = true
		}

		if !qualifies {
			continue
		}
		if candMeasured {
			if !haveMeasured || h.RTTMs < bestRTT {
				bestMeasured = ip
				bestRTT = h.RTTMs
				haveMeasured = true
			}
			continue
		}
		if !haveUnmeasured {
			firstUnmeasured = ip
			haveUnmeasured = true
		}
	}
	if haveMeasured {
		return bestMeasured, true
	}
	if haveUnmeasured {
		return firstUnmeasured, true
	}
	return netip.Addr{}, false
}

// ActiveExitForDNS returns the active exit IP when default_action is "exit"
// and an active exit is selected, or (zero, false) otherwise.
func (ec *exitClient) ActiveExitForDNS() (netip.Addr, bool) {
	if ec == nil {
		return netip.Addr{}, false
	}
	snap := ec.routeSnap.Load()
	if snap == nil || snap.defaultAction != "exit" || !snap.defaultEnabled || !snap.activeExit.IsValid() {
		return netip.Addr{}, false
	}
	return snap.activeExit, true
}

// UpsertDynamicSplitRoutes validates and upserts temporary DNS-driven split
// routes into the dynamic route map, prunes expired entries, and rebuilds the
// atomic route snapshot only when forwarding state actually changes.
func (ec *exitClient) UpsertDynamicSplitRoutes(entries []DynamicSplitRouteEntry) int {
	if ec == nil {
		return 0
	}

	now := ec.now()
	ec.mu.Lock()

	knownExits := ec.knownExitIPsLocked()
	blocked := ec.effectiveBlockedSetLocked()
	valid := make([]DynamicSplitRouteEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.TTL <= 0 || !entry.Prefix.IsValid() || entry.Prefix.Addr().Is4In6() {
			continue
		}
		r := entry.Route
		r.CIDR = entry.Prefix
		nr, err := validateSplitRoute(r, ec.isSelfFn)
		if err != nil {
			continue
		}
		if !nr.Direct && nr.Via.IsValid() {
			if _, isBlk := blocked[nr.Via.Unmap()]; isBlk {
				continue
			}
		}
		if !isSafeDynamicSplitPrefix(nr.CIDR, nr, ec.isSelfFn, knownExits) {
			continue
		}
		valid = append(valid, DynamicSplitRouteEntry{
			Prefix: nr.CIDR,
			Route:  nr,
			TTL:    entry.TTL,
			Domain: entry.Domain,
		})
	}

	pruned := ec.pruneDynamicSplitRoutesLocked(now)
	changed := pruned > 0
	if len(valid) == 0 {
		var onDyn func()
		if changed {
			ec.publishSnapshotLocked()
			onDyn = ec.onDynamicRoutesChange
		}
		ec.mu.Unlock()
		if changed && onDyn != nil {
			onDyn()
		}
		return 0
	}
	if ec.dynamicRoutes == nil {
		ec.dynamicRoutes = make(map[netip.Prefix]dynamicSplitRoute, min(len(valid), maxDynamicSplitRoutes))
	}
	for _, entry := range valid {
		exp := now.Add(entry.TTL)
		if existing, ok := ec.dynamicRoutes[entry.Prefix]; ok {
			if existing.route.Direct == entry.Route.Direct && existing.route.Via == entry.Route.Via {
				if existing.expiresAt.After(exp) {
					exp = existing.expiresAt
				}
				existing.expiresAt = exp
				existing.domain = entry.Domain
				ec.dynamicRoutes[entry.Prefix] = existing
				continue
			}
			ec.dynamicRoutes[entry.Prefix] = dynamicSplitRoute{
				route:     entry.Route,
				expiresAt: exp,
				domain:    entry.Domain,
			}
			changed = true
			continue
		}
		if len(ec.dynamicRoutes) >= maxDynamicSplitRoutes {
			ec.evictEarliestDynamicRouteLocked()
			changed = true
		}
		ec.dynamicRoutes[entry.Prefix] = dynamicSplitRoute{
			route:     entry.Route,
			expiresAt: exp,
			domain:    entry.Domain,
		}
		changed = true
	}
	var onDyn func()
	if changed {
		ec.publishSnapshotLocked()
		onDyn = ec.onDynamicRoutesChange
	}
	ec.mu.Unlock()
	if changed && onDyn != nil {
		onDyn()
	}
	return len(valid)
}

func (ec *exitClient) knownExitIPsLocked() map[netip.Addr]struct{} {
	appSnap := ec.appRulesSnap.Load()
	appLen := 0
	if appSnap != nil {
		appLen = len(appSnap.extraExits)
	}
	blocked := ec.effectiveBlockedSetLocked()
	out := make(map[netip.Addr]struct{}, len(ec.cfg.Exits)+len(ec.exitPool)+len(ec.cachedStaticExits)+len(ec.cachedRouteSetExits)+len(ec.pinnedViaIPs)+appLen+1)
	addUnblocked := func(ip netip.Addr) {
		if !ip.IsValid() {
			return
		}
		u := ip.Unmap()
		if _, isBlk := blocked[u]; isBlk {
			return
		}
		out[u] = struct{}{}
	}
	addUnblocked(ec.activeExit)
	for _, ip := range ec.cfg.Exits {
		addUnblocked(ip)
	}
	for _, grp := range ec.cfg.ExitGroups {
		for _, ip := range grp {
			addUnblocked(ip)
		}
	}
	for ip := range ec.exitPool {
		addUnblocked(ip)
	}
	for ip := range ec.cachedStaticExits {
		out[ip] = struct{}{}
	}
	for ip := range ec.cachedRouteSetExits {
		addUnblocked(ip)
	}
	for _, ip := range ec.pinnedViaIPs {
		if ip.IsValid() {
			out[ip.Unmap()] = struct{}{}
		}
	}
	if appSnap != nil {
		for _, ip := range appSnap.extraExits {
			addUnblocked(ip)
		}
	}
	return out
}

func (ec *exitClient) evictEarliestDynamicRouteLocked() {
	var oldestPfx netip.Prefix
	var oldestAt time.Time
	first := true
	for pfx, dr := range ec.dynamicRoutes {
		if first || dr.expiresAt.Before(oldestAt) {
			oldestPfx = pfx
			oldestAt = dr.expiresAt
			first = false
		}
	}
	if !first {
		delete(ec.dynamicRoutes, oldestPfx)
	}
}

func isSafeDynamicSplitAddr(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Is4In6() {
		return false
	}
	if ip.IsUnspecified() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip == ipv4BroadcastAddr {
		return false
	}
	return true
}

func isSafeDynamicSplitPrefix(pfx netip.Prefix, route ExitSplitRoute, isSelf func(netip.Addr) bool, knownExits map[netip.Addr]struct{}) bool {
	if !pfx.IsValid() || pfx.Bits() == 0 || !isSafeDynamicSplitAddr(pfx.Addr()) {
		return false
	}
	if !route.Direct && route.Via.IsValid() && pfx.Contains(route.Via) {
		return false
	}
	if isSelf != nil && isSelf(pfx.Addr()) {
		return false
	}
	for exitIP := range knownExits {
		if pfx.Contains(exitIP) {
			return false
		}
	}
	return true
}

// PruneDynamicSplitRoutes removes expired dynamic split routes and rebuilds
// the atomic route snapshot only if at least one entry was removed.
func (ec *exitClient) PruneDynamicSplitRoutes(now time.Time) int {
	if ec == nil {
		return 0
	}
	if now.IsZero() {
		now = ec.now()
	}
	ec.mu.Lock()
	removed := ec.pruneDynamicSplitRoutesLocked(now)
	var onDyn func()
	if removed > 0 {
		ec.publishSnapshotLocked()
		onDyn = ec.onDynamicRoutesChange
	}
	ec.mu.Unlock()
	if removed > 0 && onDyn != nil {
		onDyn()
	}
	return removed
}

func (ec *exitClient) pruneDynamicSplitRoutesLocked(now time.Time) int {
	if len(ec.dynamicRoutes) == 0 {
		return 0
	}
	removed := 0
	for pfx, dr := range ec.dynamicRoutes {
		if !dr.expiresAt.After(now) {
			delete(ec.dynamicRoutes, pfx)
			removed++
		}
	}
	return removed
}

// ClearDynamicSplitRoutes removes all dynamic split routes and rebuilds the
// atomic route snapshot if any entries were present.
func (ec *exitClient) ClearDynamicSplitRoutes() {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	if len(ec.dynamicRoutes) == 0 {
		ec.mu.Unlock()
		return
	}
	clear(ec.dynamicRoutes)
	ec.publishSnapshotLocked()
	onDyn := ec.onDynamicRoutesChange
	ec.mu.Unlock()
	if onDyn != nil {
		onDyn()
	}
}

// DynamicDirectPrefixes returns a sorted copy of currently unexpired dynamic
// direct-routed prefixes.
func (ec *exitClient) DynamicDirectPrefixes() []netip.Prefix {
	if ec == nil {
		return nil
	}
	now := ec.now()
	ec.mu.Lock()
	defer ec.mu.Unlock()
	if len(ec.dynamicRoutes) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(ec.dynamicRoutes))
	for pfx, dr := range ec.dynamicRoutes {
		if !dr.route.Direct {
			continue
		}
		if !dr.expiresAt.IsZero() && !dr.expiresAt.After(now) {
			continue
		}
		out = append(out, pfx)
	}
	slices.SortFunc(out, comparePrefixes)
	return out
}

// DynamicSplitRouteCount returns the number of currently unexpired dynamic
// split routes.
func (ec *exitClient) DynamicSplitRouteCount() int {
	if ec == nil {
		return 0
	}
	now := ec.now()
	ec.mu.Lock()
	defer ec.mu.Unlock()

	count := 0
	for _, dr := range ec.dynamicRoutes {
		if dr.expiresAt.After(now) {
			count++
		}
	}
	return count
}

func (ec *exitClient) publishSnapshotLocked() {
	if !ec.cfg.DefaultEnabled &&
		!ec.cfg.DefaultActionExplicit &&
		ec.cfg.DefaultAction != "direct" &&
		len(ec.cfg.SplitRoutes) == 0 &&
		len(ec.pinnedViaIPs) == 0 &&
		len(ec.dynamicRoutes) == 0 &&
		len(ec.cachedRouteSets) == 0 {
		ec.pendingSync = false
		ec.directSuppressed = false
		ec.blockingRouteSets = nil
		ec.routeSnap.Store(nil)
		return
	}

	pendingSync, directSuppressed, blocking := computePendingSyncState(ec.cachedRouteSets, ec.cfg.DefaultAction)
	ec.pendingSync = pendingSync
	ec.directSuppressed = directSuppressed
	ec.blockingRouteSets = blocking

	blocked := ec.effectiveBlockedSetLocked()
	now := ec.now()
	var dynTbl *bart.Table[ExitSplitRoute]
	var dynPeers map[netip.Addr]struct{}
	if len(ec.dynamicRoutes) > 0 {
		staticTbl := ec.cachedStaticTable
		for pfx, dr := range ec.dynamicRoutes {
			if !dr.expiresAt.After(now) {
				continue
			}
			if !dr.route.Direct && dr.route.Via.IsValid() {
				if _, isBlk := blocked[dr.route.Via.Unmap()]; isBlk {
					continue
				}
			}
			// Any covering static split_route (including broader CIDRs like 192.168.0.0/16)
			// shadows dynamic DNS-injected routes in both RouteExplicit and RouteFor.
			if staticTbl != nil {
				if sr, ok := staticTbl.Lookup(pfx.Addr()); ok && sr.CIDR.Bits() <= pfx.Bits() {
					continue
				}
			}
			if dynTbl == nil {
				dynTbl = new(bart.Table[ExitSplitRoute])
			}
			dynTbl.Insert(pfx, dr.route)
			if !dr.route.Direct && dr.route.Via.IsValid() {
				if dynPeers == nil {
					dynPeers = make(map[netip.Addr]struct{})
				}
				dynPeers[dr.route.Via.Unmap()] = struct{}{}
			}
		}
	}

	var appExits []netip.Addr
	if appSnap := ec.appRulesSnap.Load(); appSnap != nil {
		appExits = appSnap.extraExits
	}
	exits := buildExitPeerSet(ec.activeExit, ec.cfg.Exits, ec.cfg.ExitGroups, blocked, ec.cachedStaticExits, ec.cachedRouteSetExits, dynPeers, ec.pinnedViaIPs, appExits)

	var routeSetsCopy []compiledRouteSet
	if len(ec.cachedRouteSets) > 0 {
		routeSetsCopy = slices.Clone(ec.cachedRouteSets)
	}

	ec.routeSnap.Store(&exitRouteSnapshot{
		staticTable:           ec.cachedStaticTable,
		dynamicTable:          dynTbl,
		routeSets:             routeSetsCopy,
		defaultEnabled:        ec.cfg.DefaultEnabled,
		defaultAction:         ec.cfg.DefaultAction,
		defaultActionExplicit: ec.cfg.DefaultActionExplicit,
		activeExit:            ec.activeExit,
		pendingSync:           pendingSync,
		directSuppressed:      directSuppressed,
		exits:                 exits,
		blocked:               blocked,
	})
}

func buildExitPeerSet(
	active netip.Addr,
	exits []netip.Addr,
	exitGroups map[string][]netip.Addr,
	blocked map[netip.Addr]struct{},
	staticExits map[netip.Addr]struct{},
	routeSetExits map[netip.Addr]struct{},
	dynPeers map[netip.Addr]struct{},
	pinnedVia []netip.Addr,
	appExits []netip.Addr,
) map[netip.Addr]struct{} {
	total := len(exits) + len(staticExits) + len(routeSetExits) + len(dynPeers) + len(pinnedVia) + len(appExits) + 1
	for _, grp := range exitGroups {
		total += len(grp)
	}
	if !active.IsValid() && total <= 1 {
		return nil
	}
	out := make(map[netip.Addr]struct{}, total)
	if active.IsValid() {
		u := active.Unmap()
		if _, isBlk := blocked[u]; !isBlk {
			out[u] = struct{}{}
		}
	}
	for _, ip := range exits {
		if ip.IsValid() {
			u := ip.Unmap()
			if _, isBlk := blocked[u]; !isBlk {
				out[u] = struct{}{}
			}
		}
	}
	for _, grp := range exitGroups {
		for _, ip := range grp {
			if ip.IsValid() {
				u := ip.Unmap()
				if _, isBlk := blocked[u]; !isBlk {
					out[u] = struct{}{}
				}
			}
		}
	}
	for ip := range staticExits {
		out[ip] = struct{}{}
	}
	for ip := range routeSetExits {
		out[ip] = struct{}{}
	}
	for ip := range dynPeers {
		out[ip] = struct{}{}
	}
	for _, ip := range pinnedVia {
		if ip.IsValid() {
			out[ip.Unmap()] = struct{}{}
		}
	}
	for _, ip := range appExits {
		if ip.IsValid() {
			u := ip.Unmap()
			if _, isBlk := blocked[u]; !isBlk {
				out[u] = struct{}{}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// AllExitVPNIPs returns all deduplicated exit VPN IPs known to exitClient
// (active exit, exits, exit_groups, split_routes, pinnedViaIPs, route_sets,
// dynamic split routes, and per-app exit rules).
func (ec *exitClient) AllExitVPNIPs() []netip.Addr {
	if ec == nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	add := func(ip netip.Addr) {
		if !ip.IsValid() {
			return
		}
		seen[ip.Unmap()] = struct{}{}
	}

	ec.mu.Lock()
	blocked := ec.effectiveBlockedSetLocked()
	addUnblocked := func(ip netip.Addr) {
		if !ip.IsValid() {
			return
		}
		u := ip.Unmap()
		if _, isBlk := blocked[u]; isBlk {
			return
		}
		seen[u] = struct{}{}
	}
	addUnblocked(ec.activeExit)
	for _, ip := range ec.cfg.Exits {
		addUnblocked(ip)
	}
	for _, grp := range ec.cfg.ExitGroups {
		for _, ip := range grp {
			addUnblocked(ip)
		}
	}
	for ip := range ec.cachedStaticExits {
		add(ip)
	}
	for ip := range ec.cachedRouteSetExits {
		addUnblocked(ip)
	}
	for _, dr := range ec.dynamicRoutes {
		if !dr.route.Direct {
			addUnblocked(dr.route.Via)
		}
	}
	ec.mu.Unlock()

	if appSnap := ec.appRulesSnap.Load(); appSnap != nil {
		for _, ip := range appSnap.extraExits {
			addUnblocked(ip)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// SetRouteTableRegistry sets the routetable.Registry used for route_set files
// and recompiles any configured route_sets against it.
func (ec *exitClient) SetRouteTableRegistry(reg *routetable.Registry) {
	if ec == nil {
		return
	}
	ec.routeSetMu.Lock()
	defer ec.routeSetMu.Unlock()

	ec.mu.Lock()
	if ec.closed || ec.rtReg == reg {
		ec.mu.Unlock()
		return
	}
	oldReg := ec.rtReg
	oldOwns := ec.ownsRTReg
	ec.rtReg = reg
	ec.ownsRTReg = false
	routeSetCfgs := cloneExitRouteSets(ec.cfg.RouteSets)
	exitGroups := cloneExitGroups(ec.cfg.ExitGroups)
	blocked := ec.effectiveBlockedSetLocked()
	resolver := ec.assetResolver
	ec.mu.Unlock()

	var compiled []compiledRouteSet
	var nextReg *routetable.Registry
	var nextOwns bool
	if len(routeSetCfgs) > 0 {
		compiled, nextReg, nextOwns = ec.buildCompiledRouteSets(routeSetCfgs, exitGroups, blocked, reg, false, resolver)
	} else {
		nextReg = reg
	}

	ec.mu.Lock()
	if ec.closed {
		ec.mu.Unlock()
		releaseCompiledRouteSets(compiled)
		if oldOwns && oldReg != nil {
			oldReg.Close()
		}
		if nextOwns && nextReg != nil {
			nextReg.Close()
		}
		return
	}
	oldSets := ec.cachedRouteSets
	ec.rtReg = nextReg
	ec.ownsRTReg = nextOwns
	ec.setCompiledRouteSetsLocked(compiled)
	ec.publishSnapshotLocked()
	ec.mu.Unlock()

	releaseCompiledRouteSets(oldSets)
	if oldOwns && oldReg != nil {
		oldReg.Close()
	}
}

// SetRouteSetResolver configures the assetID -> local file path resolver used
// by asset-backed route_sets.
func (ec *exitClient) SetRouteSetResolver(fn func(assetID string) (path string, ok bool)) {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	ec.assetResolver = fn
	ec.mu.Unlock()
}

// SetOnChange registers a notification callback invoked outside locks when
// exitClient routing state changes (including ReloadRouteSets and OnSwap).
func (ec *exitClient) SetOnChange(fn func()) {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	ec.onRouteChange = fn
	ec.mu.Unlock()
}

// SetOnDynamicRoutesChange registers a synchronous notification callback invoked
// outside ec.mu when dynamic split routes change without bumping ec.gen.
func (ec *exitClient) SetOnDynamicRoutesChange(fn func()) {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	ec.onDynamicRoutesChange = fn
	ec.mu.Unlock()
}

// SetOnConfigReloaded registers a notification callback invoked outside locks
// after ReloadConfig successfully applies an updated exit_client configuration.
func (ec *exitClient) SetOnConfigReloaded(fn func()) {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	ec.onConfigReloaded = fn
	ec.mu.Unlock()
}

// SetPinnedViaIPs configures /32 or /128 pinned via entries in Layer 3 staticTable.
func (ec *exitClient) SetPinnedViaIPs(ips []netip.Addr) {
	if ec == nil {
		return
	}
	seen := make(map[netip.Addr]struct{}, len(ips))
	norm := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		ip, err := validateExitAddr(raw, ec.isSelfFn)
		if err != nil {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		norm = append(norm, ip)
	}
	slices.SortFunc(norm, netip.Addr.Compare)

	now := ec.now()
	ec.mu.Lock()
	if ec.closed || slices.Equal(ec.pinnedViaIPs, norm) {
		ec.mu.Unlock()
		return
	}
	ec.pinnedViaIPs = norm
	ec.rebuildStaticTableLocked()
	ec.gen++
	ec.publishSnapshotLocked()
	onChange := ec.onChange
	onRouteChange := ec.onRouteChange
	ec.mu.Unlock()

	if onRouteChange != nil {
		onRouteChange()
	}
	if onChange != nil {
		onChange(ec.Snapshot(now))
	}
}

// ReloadRouteSets re-resolves asset/path route_sets, updates pending_sync state,
// bumps Gen, and fires OnChange callbacks.
func (ec *exitClient) ReloadRouteSets() {
	if ec == nil {
		return
	}
	now := ec.now()

	ec.routeSetMu.Lock()

	ec.mu.Lock()
	if ec.closed {
		ec.mu.Unlock()
		ec.routeSetMu.Unlock()
		return
	}
	routeSetCfgs := cloneExitRouteSets(ec.cfg.RouteSets)
	exitGroups := cloneExitGroups(ec.cfg.ExitGroups)
	blocked := ec.effectiveBlockedSetLocked()
	reg := ec.rtReg
	ownsReg := ec.ownsRTReg
	resolver := ec.assetResolver
	ec.mu.Unlock()

	compiled, nextReg, nextOwns := ec.buildCompiledRouteSets(routeSetCfgs, exitGroups, blocked, reg, ownsReg, resolver)

	ec.mu.Lock()
	if ec.closed {
		ec.mu.Unlock()
		ec.routeSetMu.Unlock()
		releaseCompiledRouteSets(compiled)
		if nextOwns && nextReg != nil && nextReg != ec.rtReg {
			nextReg.Close()
		}
		return
	}
	oldSets := ec.cachedRouteSets
	ec.rtReg = nextReg
	ec.ownsRTReg = nextOwns
	ec.setCompiledRouteSetsLocked(compiled)
	ec.gen++
	ec.publishSnapshotLocked()
	var immediateWarm []netip.Addr
	var warmFn func(netip.Addr)
	if ec.cfg.StandbyWarmupInterval > 0 && ec.warmPeerFn != nil {
		immediateWarm = ec.collectRouteSetAndGroupWarmTargetsLocked()
		warmFn = ec.warmPeerFn
	}
	onChange := ec.onChange
	onRouteChange := ec.onRouteChange
	ec.mu.Unlock()
	ec.routeSetMu.Unlock()

	releaseCompiledRouteSets(oldSets)
	ec.warmPeersNow(immediateWarm, warmFn, now)
	ec.nudgeMonitor()
	if onRouteChange != nil {
		onRouteChange()
	}
	if onChange != nil {
		onChange(ec.Snapshot(now))
	}
}

// RouteExplain evaluates the 7-layer routing pipeline for dst without performing
// DNS lookups. Layer 2 (probe port overrides) and Layer 7 per-app UID rules
// are skipped and reported in SkippedLayers.
func (ec *exitClient) RouteExplain(
	dst netip.Addr,
	selfContains, meshContains func(netip.Addr) bool,
	specificUnsafe func(netip.Addr) []netip.Addr,
) ExitRouteExplainResult {
	skipped := []string{"layer2:probe_port_overrides", "layer7:app_uid_rules"}
	var snap *exitRouteSnapshot
	if ec != nil {
		snap = ec.routeSnap.Load()
	}
	pendingSync := snap != nil && snap.pendingSync
	res := ExitRouteExplainResult{
		IP:            dst,
		PendingSync:   pendingSync,
		SkippedLayers: skipped,
	}
	if !dst.IsValid() {
		res.Layer = "invalid"
		res.Decision = exitRouteNoMatch.String()
		return res
	}
	dst = dst.Unmap()
	res.IP = dst

	// Layer 1: local self / mesh peer addresses.
	if selfContains != nil && selfContains(dst) {
		res.Layer = "layer1:self"
		res.Decision = exitRouteDirect.String()
		res.Rule = "self_vpn"
		return res
	}
	if meshContains != nil && meshContains(dst) {
		res.Layer = "layer1:mesh"
		res.Decision = exitRoutePeer.String()
		res.Target = dst
		res.Rule = "mesh_vpn"
		return res
	}

	// Layer 2: probePortOverrides (skipped in IP-only explain).
	// Layer 3: staticTable (split_routes + pinnedViaIPs).
	if snap != nil && snap.staticTable != nil {
		if rule, ok := snap.staticTable.Lookup(dst); ok {
			res.Layer = "layer3:static_split"
			res.Rule = rule.CIDR.String()
			if rule.Direct {
				res.Decision = exitRouteDirect.String()
			} else {
				res.Decision = exitRoutePeer.String()
				res.Target = rule.Via
			}
			return res
		}
	}

	// Layer 4: dynamicTable (MeshDNS dynamic split routes).
	if snap != nil && snap.dynamicTable != nil {
		if rule, ok := snap.dynamicTable.Lookup(dst); ok {
			res.Layer = "layer4:dynamic_split"
			res.Rule = rule.CIDR.String()
			if rule.Direct {
				res.Decision = exitRouteDirect.String()
			} else {
				res.Decision = exitRoutePeer.String()
				res.Target = rule.Via
			}
			return res
		}
	}

	// Layer 5: routeSets in declared order.
	if snap != nil && len(snap.routeSets) > 0 {
		seenBlockingUnloaded := false
		for i := range snap.routeSets {
			rs := &snap.routeSets[i]
			if !rs.loaded {
				if !rs.optional && rs.action != "direct" {
					seenBlockingUnloaded = true
				}
				continue
			}
			if !rs.handle.Contains(dst) {
				continue
			}
			res.Layer = "layer5:route_set"
			res.Rule = rs.name
			switch rs.action {
			case "direct":
				if seenBlockingUnloaded {
					res.Decision = exitRouteDrop.String()
				} else {
					res.Decision = exitRouteDirect.String()
				}
			case "drop":
				res.Decision = exitRouteDrop.String()
			case "via":
				if len(rs.candidates) == 0 {
					res.Decision = exitRouteDrop.String()
				} else {
					res.Decision = exitRoutePeer.String()
					res.Target = selectFirstHealthyCandidate(rs.candidates, ec.healthSnap.Load())
				}
			}
			return res
		}
	}

	// Layer 6: unsafe_routes (SpecificRoutesFor).
	if specificUnsafe != nil {
		if gws := specificUnsafe(dst); len(gws) > 0 {
			res.Layer = "layer6:unsafe_routes"
			res.Decision = exitRoutePeer.String()
			if gws[0].IsValid() {
				res.Target = gws[0]
			}
			res.Rule = fmt.Sprintf("gateways=%d", len(gws))
			return res
		}
	}

	// Layer 7: defaultAction (app UID rules skipped in IP-only explain).
	res.Layer = "layer7:default"
	if snap == nil {
		res.Decision = exitRouteNoMatch.String()
		res.Rule = "unconfigured"
		return res
	}
	switch snap.defaultAction {
	case "exit":
		if snap.activeExit.IsValid() {
			res.Decision = exitRoutePeer.String()
			res.Target = snap.activeExit
			res.Rule = "default_action:exit"
		} else {
			res.Decision = exitRouteDrop.String()
			res.Rule = "default_action:exit (no active exit)"
		}
	case "direct":
		if snap.pendingSync {
			res.Decision = exitRouteDrop.String()
			res.Rule = "default_action:direct (pending_sync)"
		} else {
			res.Decision = exitRouteDirect.String()
			res.Rule = "default_action:direct"
		}
	default:
		if snap.defaultActionExplicit {
			res.Decision = exitRouteDrop.String()
			res.Rule = "default_action:drop"
		} else {
			res.Decision = exitRouteNoMatch.String()
			res.Rule = "default_enabled:false"
		}
	}
	return res
}

func (ec *exitClient) onRouteSetSwap() {
	if ec == nil {
		return
	}
	now := ec.now()
	ec.mu.Lock()
	if ec.closed {
		ec.mu.Unlock()
		return
	}
	ec.gen++
	ec.publishSnapshotLocked()
	onChange := ec.onChange
	onRouteChange := ec.onRouteChange
	ec.mu.Unlock()

	if onRouteChange != nil {
		onRouteChange()
	}
	if onChange != nil {
		onChange(ec.Snapshot(now))
	}
}

func (ec *exitClient) rebuildStaticTableLocked() {
	if len(ec.cfg.SplitRoutes) == 0 && len(ec.pinnedViaIPs) == 0 {
		ec.cachedStaticTable = nil
		ec.cachedStaticExits = nil
		return
	}
	tbl := new(bart.Table[ExitSplitRoute])
	exits := make(map[netip.Addr]struct{}, len(ec.cfg.SplitRoutes)+len(ec.pinnedViaIPs))
	for _, ip := range ec.pinnedViaIPs {
		pfx := netip.PrefixFrom(ip, ip.BitLen())
		tbl.Insert(pfx, ExitSplitRoute{
			CIDR:    pfx,
			Via:     ip,
			Comment: "pinned",
		})
		exits[ip] = struct{}{}
	}
	for _, r := range ec.cfg.SplitRoutes {
		tbl.Insert(r.CIDR, r)
		if !r.Direct && r.Via.IsValid() {
			exits[r.Via.Unmap()] = struct{}{}
		}
	}
	ec.cachedStaticTable = tbl
	if len(exits) == 0 {
		exits = nil
	}
	ec.cachedStaticExits = exits
}

func routeSetCandidates(rs ExitRouteSetConfig, exitGroups map[string][]netip.Addr, blocked map[netip.Addr]struct{}) []netip.Addr {
	if rs.Action != "via" {
		return nil
	}
	var raw []netip.Addr
	if len(rs.Via) > 0 {
		raw = rs.Via
	} else if rs.ExitGroup != "" {
		raw = exitGroups[rs.ExitGroup]
	}
	return slices.Clone(filterUnblockedExits(raw, blocked))
}

func rebuildCompiledRouteSetCandidates(
	sets []compiledRouteSet,
	routeSetCfgs []ExitRouteSetConfig,
	exitGroups map[string][]netip.Addr,
	blocked map[netip.Addr]struct{},
) []compiledRouteSet {
	if len(sets) == 0 {
		return nil
	}
	out := slices.Clone(sets)
	for i := range out {
		if i < len(routeSetCfgs) {
			out[i].candidates = routeSetCandidates(routeSetCfgs[i], exitGroups, blocked)
		} else {
			out[i].candidates = filterUnblockedExits(out[i].candidates, blocked)
		}
	}
	return out
}

func (ec *exitClient) buildCompiledRouteSets(
	routeSetCfgs []ExitRouteSetConfig,
	exitGroups map[string][]netip.Addr,
	blocked map[netip.Addr]struct{},
	reg *routetable.Registry,
	ownsReg bool,
	resolver func(assetID string) (string, bool),
) ([]compiledRouteSet, *routetable.Registry, bool) {
	if len(routeSetCfgs) == 0 {
		return nil, reg, ownsReg
	}
	compiled := make([]compiledRouteSet, 0, len(routeSetCfgs))
	for _, rs := range routeSetCfgs {
		if rs.Type == "domain" {
			// Domain-only route sets are consumed by MeshDNS and ignored by IP-only exit_client.
			continue
		}
		crs := compiledRouteSet{
			name:       rs.Name,
			action:     rs.Action,
			optional:   rs.Optional,
			candidates: routeSetCandidates(rs, exitGroups, blocked),
			stats:      ec.counterForRouteSet(rs.Name),
		}

		path := rs.Path
		resolved := path != ""
		if !resolved && rs.Asset != "" && resolver != nil {
			if p, ok := resolver(rs.Asset); ok && strings.TrimSpace(p) != "" {
				path = p
				resolved = true
			}
		}
		if resolved {
			if reg == nil {
				reg = routetable.NewRegistry(ec.l)
				ownsReg = true
			}
			var h *routetable.Handle
			var err error
			switch rs.Type {
			case "cidr":
				h, err = reg.OpenCIDR(path, rs.WatchInterval, rs.Bounds)
			case "mixed":
				h, err = reg.OpenMixedCIDR(path, rs.WatchInterval, rs.Bounds)
			case "mmdb":
				h, err = reg.OpenMMDB(path, rs.WatchInterval, rs.Countries, routetable.MMDBOptions{})
			}
			if err != nil {
				ec.l.Warn("Failed to open route_set", "name", rs.Name, "type", rs.Type, "path", path, "asset", rs.Asset, "error", err)
			} else {
				crs.loaded = true
				crs.handle = h
				crs.unsub = h.SubscribeOnSwap(ec.onRouteSetSwap)
			}
		}
		compiled = append(compiled, crs)
	}
	return compiled, reg, ownsReg
}

func (ec *exitClient) setCompiledRouteSetsLocked(compiled []compiledRouteSet) {
	ec.cachedRouteSets = compiled
	if len(compiled) == 0 {
		ec.cachedRouteSetExits = nil
		return
	}
	exits := make(map[netip.Addr]struct{})
	for i := range compiled {
		for _, ip := range compiled[i].candidates {
			if ip.IsValid() {
				exits[ip.Unmap()] = struct{}{}
			}
		}
	}
	if len(exits) == 0 {
		exits = nil
	}
	ec.cachedRouteSetExits = exits
}

func releaseCompiledRouteSets(sets []compiledRouteSet) {
	for i := range sets {
		if sets[i].unsub != nil {
			sets[i].unsub()
		}
		if sets[i].handle != nil {
			sets[i].handle.Release()
		}
	}
}

func computePendingSyncState(routeSets []compiledRouteSet, defaultAction string) (pendingSync, directSuppressed bool, blocking []string) {
	seenBlockingUnloaded := false
	hasDirectBelow := false
	for i := range routeSets {
		rs := &routeSets[i]
		if !rs.loaded {
			if !rs.optional && rs.action != "direct" {
				seenBlockingUnloaded = true
				blocking = append(blocking, rs.name)
			} else if rs.action == "direct" && seenBlockingUnloaded {
				hasDirectBelow = true
			}
			continue
		}
		if rs.action == "direct" && seenBlockingUnloaded {
			hasDirectBelow = true
		}
	}
	pendingSync = len(blocking) > 0
	directSuppressed = pendingSync && (hasDirectBelow || defaultAction == "direct")
	return pendingSync, directSuppressed, blocking
}

func exitConfiguredSet(exits []netip.Addr, groups map[string][]netip.Addr) map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{}, len(exits))
	for _, ip := range exits {
		if ip.IsValid() {
			out[ip.Unmap()] = struct{}{}
		}
	}
	for _, grp := range groups {
		for _, ip := range grp {
			if ip.IsValid() {
				out[ip.Unmap()] = struct{}{}
			}
		}
	}
	return out
}

func routeSetsEqual(a, b []ExitRouteSetConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name ||
			a[i].Type != b[i].Type ||
			a[i].Path != b[i].Path ||
			a[i].Asset != b[i].Asset ||
			a[i].Action != b[i].Action ||
			a[i].ExitGroup != b[i].ExitGroup ||
			a[i].WatchInterval != b[i].WatchInterval ||
			a[i].Optional != b[i].Optional ||
			a[i].Bounds != b[i].Bounds ||
			!slices.Equal(a[i].Countries, b[i].Countries) ||
			!slices.Equal(a[i].Via, b[i].Via) {
			return false
		}
	}
	return true
}

func exitGroupsEqual(a, b map[string][]netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !slices.Equal(va, vb) {
			return false
		}
	}
	return true
}

func (ec *exitClient) hasExitPeer(ip netip.Addr) bool {
	if ec == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	snap := ec.routeSnap.Load()
	if snap != nil {
		if _, isBlk := snap.blocked[ip]; !isBlk && snap.activeExit == ip {
			return true
		}
		if _, ok := snap.exits[ip]; ok {
			return true
		}
	}
	if appSnap := ec.appRulesSnap.Load(); appSnap != nil {
		if _, ok := appSnap.extraSet[ip]; ok {
			if snap != nil {
				_, isBlk := snap.blocked[ip]
				return !isBlk
			}
			ec.mu.Lock()
			isBlk := ec.isBlockedLocked(ip)
			ec.mu.Unlock()
			return !isBlk
		}
	}
	return false
}

func (ec *exitClient) now() time.Time {
	return ec.nowFn()
}

// ReloadConfig applies live YAML reloads to exit_client settings, keeping the
// previous valid state and marking reload failure on invalid input.
func (ec *exitClient) ReloadConfig(c *config.C, r *config.Reload) {
	if !c.HasChanged("exit_client") {
		return
	}
	cfg, err := parseExitClientConfig(c)
	if err != nil {
		ec.l.Error("Failed to reload exit_client config, keeping previous policy", "error", err)
		if r != nil {
			r.Failed()
		}
		return
	}
	exits := cfg.Exits
	blockedExits := slices.Clone(cfg.BlockedExits)
	if blockedExits == nil {
		blockedExits = []netip.Addr{}
	}
	routes := cfg.SplitRoutes
	exitGroups := cloneExitGroups(cfg.ExitGroups)
	if exitGroups == nil {
		exitGroups = map[string][]netip.Addr{}
	}
	routeSets := cloneExitRouteSets(cfg.RouteSets)
	if routeSets == nil {
		routeSets = []ExitRouteSetConfig{}
	}
	defaultAction := cfg.DefaultAction
	defaultActionExplicit := cfg.DefaultActionExplicit
	err = ec.Configure(ExitClientUpdate{
		DefaultAction:         &defaultAction,
		defaultActionExplicit: &defaultActionExplicit,
		Exits:                 &exits,
		BlockedExits:          &blockedExits,
		ExitGroups:            &exitGroups,
		PinManualExit:         &cfg.PinManualExit,
		AutoFailover:          &cfg.AutoFailover,
		AutoFailback:          &cfg.AutoFailback,
		FailoverInterval:      &cfg.FailoverInterval,
		FailoverThreshold:     &cfg.FailoverThreshold,
		StandbyWarmupInterval: &cfg.StandbyWarmupInterval,
		StandbyWarmupCount:    &cfg.StandbyWarmupCount,
		SplitRoutes:           &routes,
		RouteSets:             &routeSets,
	})
	if err != nil {
		ec.l.Error("Failed to apply reloaded exit_client config, keeping previous policy", "error", err)
		if r != nil {
			r.Failed()
		}
		return
	}
	ec.l.Info("Reloaded exit_client config",
		"defaultEnabled", cfg.DefaultEnabled,
		"defaultAction", cfg.DefaultAction,
		"defaultActionExplicit", cfg.DefaultActionExplicit,
		"exits", len(cfg.Exits),
		"exitGroups", len(cfg.ExitGroups),
		"splitRoutes", len(cfg.SplitRoutes),
		"routeSets", len(cfg.RouteSets),
	)
	ec.mu.Lock()
	onConfigReloaded := ec.onConfigReloaded
	ec.mu.Unlock()
	if onConfigReloaded != nil {
		onConfigReloaded()
	}
}

// probeInterfacePeerHealth inspects HostMap, path_probe, and bulk_probe state
// for ip without mutating relayState or waking idle peers.
func probeInterfacePeerHealth(f *Interface, ip netip.Addr, now time.Time) exitPeerHealth {
	if f == nil || f.hostMap == nil || !ip.IsValid() {
		return exitPeerHealth{}
	}
	pending := f.handshakeManager != nil && f.handshakeManager.hasPendingVpnAddr(ip)
	hi := f.hostMap.QueryVpnAddr(ip)
	if hi == nil {
		return exitPeerHealth{HasPendingHandshake: pending}
	}
	h := exitPeerHealth{HasTunnel: true, HasPendingHandshake: pending}
	if hc := hi.GetCert(); hc != nil && hc.Certificate != nil {
		h.Name = trimOriginName(hc.Certificate.Name())
	}

	hasPath := resolveExitPeerPath(f.hostMap, hi, &h)
	h.Reachable = hasPath && (!hi.isPendingDeletion() || hi.hasInboundTraffic())

	if curKey, haveCur := hi.currentPathKey(); haveCur {
		hi.probeMu.Lock()
		st, ok := hi.statFor(curKey)
		hi.probeMu.Unlock()
		if ok && st.rounds > 0 {
			h.LastProbeAt = st.lastAt
			h.LossPct = roundTenth(st.lossRatio() * 100)
			if typ, okTyp := st.typical(); okTyp {
				h.RTTMs = roundTenth(float64(typ.Microseconds()) / 1000)
			}
		}
		if br, ok := hi.bulkResultFor(curKey); ok && now.Sub(br.At) <= bulkProbeBlockTTL {
			h.BulkState = br.State
		}
	}
	return h
}

func resolveExitPeerPath(hm *HostMap, hi *HostInfo, out *exitPeerHealth) bool {
	remote, uplink := hi.GetRemoteVia()
	pin := hi.PinnedRelay()
	hasDirect := remote.IsValid()

	if pin.IsValid() && hi.relayState.hasRelay(pin) {
		if rhi, r, err := hm.QueryVpnAddrsRelayFor(hi.vpnAddrs, pin); err == nil && rhi != nil {
			out.Direct = false
			out.Via = pin
			if next := hi.PinnedChainNext(); next.IsValid() {
				out.Chain = next
			} else if r != nil && r.ChainNext.IsValid() {
				out.Chain = r.ChainNext
			}
			return true
		}
	}
	if hasDirect {
		out.Direct = true
		out.Uplink = uint32(uplink)
		return true
	}
	for _, relayIP := range hi.relayState.CopyRelayIps() {
		if rhi, r, err := hm.QueryVpnAddrsRelayFor(hi.vpnAddrs, relayIP); err == nil && rhi != nil {
			out.Direct = false
			out.Via = relayIP
			if r != nil && r.ChainNext.IsValid() {
				out.Chain = r.ChainNext
			}
			return true
		}
	}
	return false
}

// parseExitClientConfig reads and validates the optional exit_client YAML section.
func parseExitClientConfig(c *config.C) (ExitClientConfig, error) {
	cfg := defaultExitClientConfig()
	if !c.IsSet("exit_client") {
		return cfg, nil
	}
	hasDefaultEnabled := c.IsSet("exit_client.default_enabled")
	hasDefaultAction := c.IsSet("exit_client.default_action")
	if hasDefaultEnabled && hasDefaultAction {
		return cfg, errors.New("exit_client.default_enabled and exit_client.default_action are mutually exclusive")
	}
	var err error
	if hasDefaultAction {
		if err = parseExitClientDefaultAction(c, &cfg); err != nil {
			return cfg, err
		}
	} else {
		if cfg.DefaultEnabled, err = parseExitNatBool(c, "exit_client.default_enabled", false); err != nil {
			return cfg, err
		}
		if cfg.DefaultEnabled {
			cfg.DefaultAction = "exit"
		} else {
			cfg.DefaultAction = "drop"
		}
		cfg.DefaultActionExplicit = false
	}
	if cfg.DirectMode, err = parseExitClientDirectMode(c); err != nil {
		return cfg, err
	}
	if cfg.PinManualExit, err = parseExitNatBool(c, "exit_client.pin_manual_exit", false); err != nil {
		return cfg, err
	}
	if cfg.AutoFailover, err = parseExitNatBool(c, "exit_client.auto_failover", true); err != nil {
		return cfg, err
	}
	if cfg.AutoFailback, err = parseExitNatBool(c, "exit_client.auto_failback", false); err != nil {
		return cfg, err
	}
	if cfg.FailoverInterval, err = parseExitNatDuration(c, "exit_client.failover_interval", defaultExitFailoverInterval); err != nil {
		return cfg, err
	}
	if cfg.FailoverThreshold, err = parseExitNatPosInt(c, "exit_client.failover_threshold", defaultExitFailoverThreshold); err != nil {
		return cfg, err
	}
	if cfg.StandbyWarmupInterval, err = parseExitClientNonNegDuration(c, "exit_client.standby_warmup_interval", defaultExitStandbyWarmupInterval); err != nil {
		return cfg, err
	}
	if cfg.StandbyWarmupCount, err = parseExitNatPosInt(c, "exit_client.standby_warmup_count", defaultExitStandbyWarmupCount); err != nil {
		return cfg, err
	}
	if cfg.Exits, err = parseExitClientExits(c); err != nil {
		return cfg, err
	}
	if cfg.BlockedExits, err = parseExitClientBlockedExits(c); err != nil {
		return cfg, err
	}
	if cfg.ExitGroups, err = parseExitClientExitGroups(c); err != nil {
		return cfg, err
	}
	if cfg.SplitRoutes, err = parseExitClientSplitRoutes(c); err != nil {
		return cfg, err
	}
	if cfg.RouteSets, err = parseExitClientRouteSets(c); err != nil {
		return cfg, err
	}
	return normalizeExitClientConfig(cfg, nil)
}

func parseExitClientDefaultAction(c *config.C, cfg *ExitClientConfig) error {
	raw := c.Get("exit_client.default_action")
	s, ok := raw.(string)
	if !ok {
		return fmt.Errorf("exit_client.default_action must be a string, got %T", raw)
	}
	s = strings.TrimSpace(s)
	switch s {
	case "exit", "direct", "drop":
		cfg.DefaultAction = s
		cfg.DefaultActionExplicit = true
		cfg.DefaultEnabled = (s == "exit")
		return nil
	default:
		return fmt.Errorf("exit_client.default_action %q must be \"exit\", \"direct\", or \"drop\"", s)
	}
}

func parseExitClientDirectMode(c *config.C) (string, error) {
	if !c.IsSet("exit_client.direct_mode") {
		return "", nil
	}
	raw := c.Get("exit_client.direct_mode")
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("exit_client.direct_mode must be a string, got %T", raw)
	}
	s = strings.TrimSpace(s)
	switch s {
	case "", "userspace", "os":
		return s, nil
	default:
		return "", fmt.Errorf("exit_client.direct_mode %q must be \"userspace\" or \"os\"", s)
	}
}

func parseExitClientExitGroups(c *config.C) (map[string][]netip.Addr, error) {
	raw := c.Get("exit_client.exit_groups")
	if raw == nil {
		return nil, nil
	}
	gm, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("exit_client.exit_groups must be a map, got %T", raw)
	}
	out := make(map[string][]netip.Addr, len(gm))
	for k, v := range gm {
		name := strings.TrimSpace(k)
		if name == "" {
			return nil, errors.New("exit_client.exit_groups: group name must not be empty")
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("exit_client.exit_groups: duplicate group %q", name)
		}
		addrs, err := parseExitClientAddrSlice(fmt.Sprintf("exit_client.exit_groups.%s", name), v)
		if err != nil {
			return nil, err
		}
		out[name] = addrs
	}
	return out, nil
}

func parseExitClientAddrSlice(field string, raw any) ([]netip.Addr, error) {
	var rawStrs []string
	switch v := raw.(type) {
	case []string:
		rawStrs = v
	case []any:
		rawStrs = make([]string, len(v))
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be an IP string, got %T", field, i, item)
			}
			rawStrs[i] = s
		}
	default:
		return nil, fmt.Errorf("%s must be a list of IP addresses, got %T", field, raw)
	}
	out := make([]netip.Addr, 0, len(rawStrs))
	for i, rawStr := range rawStrs {
		s := strings.TrimSpace(rawStr)
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %q: %w", field, i, rawStr, err)
		}
		out = append(out, ip)
	}
	return out, nil
}

func parseExitClientRouteSets(c *config.C) ([]ExitRouteSetConfig, error) {
	raw := c.Get("exit_client.route_sets")
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("exit_client.route_sets must be a list, got %T", raw)
	}
	out := make([]ExitRouteSetConfig, 0, len(list))
	for i, item := range list {
		rs, err := parseExitClientRouteSet(item)
		if err != nil {
			return nil, fmt.Errorf("exit_client.route_sets[%d]: %w", i, err)
		}
		out = append(out, rs)
	}
	return out, nil
}

func parseExitClientRouteSet(item any) (ExitRouteSetConfig, error) {
	rm, ok := item.(map[string]any)
	if !ok {
		return ExitRouteSetConfig{}, fmt.Errorf("entry must be a map, got %T", item)
	}
	var rs ExitRouteSetConfig

	if rawName, exists := rm["name"]; exists && rawName != nil {
		s, ok := rawName.(string)
		if !ok {
			return ExitRouteSetConfig{}, fmt.Errorf("name must be a string, got %T", rawName)
		}
		rs.Name = strings.TrimSpace(s)
	}
	if rawType, exists := rm["type"]; exists && rawType != nil {
		s, ok := rawType.(string)
		if !ok {
			return ExitRouteSetConfig{}, fmt.Errorf("type must be a string, got %T", rawType)
		}
		rs.Type = strings.TrimSpace(s)
	}
	if rawPath, exists := rm["path"]; exists && rawPath != nil {
		s, ok := rawPath.(string)
		if !ok {
			return ExitRouteSetConfig{}, fmt.Errorf("path must be a string, got %T", rawPath)
		}
		rs.Path = strings.TrimSpace(s)
	}
	if rawAsset, exists := rm["asset"]; exists && rawAsset != nil {
		s, ok := rawAsset.(string)
		if !ok {
			return ExitRouteSetConfig{}, fmt.Errorf("asset must be a string, got %T", rawAsset)
		}
		rs.Asset = strings.TrimSpace(s)
	}
	if rawCountries, exists := rm["countries"]; exists && rawCountries != nil {
		countries, err := parseRouteSetStringSlice("countries", rawCountries)
		if err != nil {
			return ExitRouteSetConfig{}, err
		}
		rs.Countries = countries
	}
	if rawAction, exists := rm["action"]; exists && rawAction != nil {
		s, ok := rawAction.(string)
		if !ok {
			return ExitRouteSetConfig{}, fmt.Errorf("action must be a string, got %T", rawAction)
		}
		rs.Action = strings.TrimSpace(s)
	}
	if rawVia, exists := rm["via"]; exists && rawVia != nil {
		via, err := parseExitClientAddrSlice("via", rawVia)
		if err != nil {
			return ExitRouteSetConfig{}, err
		}
		rs.Via = via
	}
	if rawGroup, exists := rm["exit_group"]; exists && rawGroup != nil {
		s, ok := rawGroup.(string)
		if !ok {
			return ExitRouteSetConfig{}, fmt.Errorf("exit_group must be a string, got %T", rawGroup)
		}
		rs.ExitGroup = strings.TrimSpace(s)
	}
	if rawWI, exists := rm["watch_interval"]; exists && rawWI != nil {
		d, err := parseRouteSetNonNegDuration("watch_interval", rawWI)
		if err != nil {
			return ExitRouteSetConfig{}, err
		}
		rs.WatchInterval = d
	}
	if rawOpt, exists := rm["optional"]; exists && rawOpt != nil {
		if b, ok := config.AsBool(rawOpt); ok {
			rs.Optional = b
		} else if s, ok := rawOpt.(string); ok {
			b, err := strconv.ParseBool(s)
			if err != nil {
				return ExitRouteSetConfig{}, fmt.Errorf("optional must be a boolean, got %v", rawOpt)
			}
			rs.Optional = b
		} else {
			return ExitRouteSetConfig{}, fmt.Errorf("optional must be a boolean, got %T", rawOpt)
		}
	}

	bounds, err := parseRouteSetBounds(rm)
	if err != nil {
		return ExitRouteSetConfig{}, err
	}
	rs.Bounds = bounds
	return rs, nil
}

func parseRouteSetStringSlice(field string, raw any) ([]string, error) {
	switch v := raw.(type) {
	case []string:
		return slices.Clone(v), nil
	case []any:
		out := make([]string, len(v))
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be a string, got %T", field, i, item)
			}
			out[i] = s
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%s must be a list of strings, got %T", field, raw)
	}
}

func parseRouteSetNonNegDuration(key string, raw any) (time.Duration, error) {
	switch v := raw.(type) {
	case int:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case int64:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case uint64:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case string:
		if v == "0" {
			return 0, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", key, err)
		}
		if d < 0 {
			return 0, fmt.Errorf("%s must be >= 0, got %s", key, d)
		}
		return d, nil
	default:
		return 0, fmt.Errorf("%s must be a duration string or 0, got %T", key, raw)
	}
}

func parseRouteSetBounds(rm map[string]any) (routetable.CIDRBounds, error) {
	var bounds routetable.CIDRBounds
	rawBounds, hasBoundsMap := rm["bounds"]
	hasTopBound := false
	for _, k := range []string{"min_prefixes", "max_prefixes", "min_v4_bits", "min_v6_bits"} {
		if v, ok := rm[k]; ok && v != nil {
			hasTopBound = true
			break
		}
	}
	if hasBoundsMap && rawBounds != nil && hasTopBound {
		return routetable.CIDRBounds{}, errors.New("bounds sub-map and top-level bound fields are mutually exclusive")
	}
	src := rm
	if hasBoundsMap && rawBounds != nil {
		bm, ok := rawBounds.(map[string]any)
		if !ok {
			return routetable.CIDRBounds{}, fmt.Errorf("bounds must be a map, got %T", rawBounds)
		}
		src = bm
	}
	var err error
	if bounds.MinPrefixes, err = parseOptionalNonNegInt(src, "min_prefixes"); err != nil {
		return routetable.CIDRBounds{}, err
	}
	if bounds.MaxPrefixes, err = parseOptionalNonNegInt(src, "max_prefixes"); err != nil {
		return routetable.CIDRBounds{}, err
	}
	if bounds.MinV4Bits, err = parseOptionalNonNegInt(src, "min_v4_bits"); err != nil {
		return routetable.CIDRBounds{}, err
	}
	if bounds.MinV6Bits, err = parseOptionalNonNegInt(src, "min_v6_bits"); err != nil {
		return routetable.CIDRBounds{}, err
	}
	return bounds, nil
}

func parseOptionalNonNegInt(m map[string]any, key string) (int, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return 0, nil
	}
	n, err := parseExitNatIntValue(raw, 10)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func parseExitClientNonNegDuration(c *config.C, key string, def time.Duration) (time.Duration, error) {
	raw := c.Get(key)
	if raw == nil {
		return def, nil
	}
	switch v := raw.(type) {
	case int:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case int64:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case uint64:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case string:
		if v == "0" {
			return 0, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", key, err)
		}
		if d < 0 {
			return 0, fmt.Errorf("%s must be >= 0, got %s", key, d)
		}
		return d, nil
	default:
		return 0, fmt.Errorf("%s must be a duration string or 0, got %T", key, raw)
	}
}

func parseExitClientExits(c *config.C) ([]netip.Addr, error) {
	return parseExitClientAddrSliceKey(c, "exit_client.exits")
}

func parseExitClientBlockedExits(c *config.C) ([]netip.Addr, error) {
	return parseExitClientAddrSliceKey(c, "exit_client.blocked_exits")
}

func parseExitClientAddrSliceKey(c *config.C, key string) ([]netip.Addr, error) {
	raw, err := c.GetStringSliceStrict(key)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Addr, 0, len(raw))
	for i, s := range raw {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %q: %w", key, i, s, err)
		}
		out = append(out, ip)
	}
	return out, nil
}

func parseExitClientSplitRoutes(c *config.C) ([]ExitSplitRoute, error) {
	raw := c.Get("exit_client.split_routes")
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("exit_client.split_routes must be a list, got %T", raw)
	}
	out := make([]ExitSplitRoute, 0, len(list))
	for i, item := range list {
		rule, err := parseExitClientSplitRoute(item)
		if err != nil {
			return nil, fmt.Errorf("exit_client.split_routes[%d]: %w", i, err)
		}
		out = append(out, rule)
	}
	return out, nil
}

func parseExitClientSplitRoute(item any) (ExitSplitRoute, error) {
	em, ok := item.(map[string]any)
	if !ok {
		return ExitSplitRoute{}, fmt.Errorf("entry must be a map, got %T", item)
	}
	var rule ExitSplitRoute
	rawCIDR, ok := em["cidr"].(string)
	if !ok || rawCIDR == "" {
		return ExitSplitRoute{}, errors.New("cidr is required")
	}
	pfx, err := netip.ParsePrefix(rawCIDR)
	if err != nil {
		return ExitSplitRoute{}, fmt.Errorf("invalid cidr %q: %w", rawCIDR, err)
	}
	rule.CIDR = pfx
	if rawDirect, exists := em["direct"]; exists && rawDirect != nil {
		if b, ok := config.AsBool(rawDirect); ok {
			rule.Direct = b
		} else if s, ok := rawDirect.(string); ok {
			b, err := strconv.ParseBool(s)
			if err != nil {
				return ExitSplitRoute{}, fmt.Errorf("direct must be a boolean, got %v", rawDirect)
			}
			rule.Direct = b
		} else {
			return ExitSplitRoute{}, fmt.Errorf("direct must be a boolean, got %T", rawDirect)
		}
	}
	if rawVia, exists := em["via"]; exists && rawVia != nil {
		s, ok := rawVia.(string)
		if !ok {
			return ExitSplitRoute{}, fmt.Errorf("via must be a string, got %T", rawVia)
		}
		if s != "" {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return ExitSplitRoute{}, fmt.Errorf("invalid via %q: %w", s, err)
			}
			rule.Via = ip
		}
	}
	if rawComment, exists := em["comment"]; exists && rawComment != nil {
		s, ok := rawComment.(string)
		if !ok {
			return ExitSplitRoute{}, fmt.Errorf("comment must be a string, got %T", rawComment)
		}
		rule.Comment = s
	}
	return rule, nil
}

func normalizeExitClientConfig(in ExitClientConfig, isSelf func(netip.Addr) bool) (ExitClientConfig, error) {
	out := in

	out.DefaultAction = strings.TrimSpace(out.DefaultAction)
	if out.DefaultAction == "" {
		if out.DefaultEnabled {
			out.DefaultAction = "exit"
		} else {
			out.DefaultAction = "drop"
		}
	} else {
		switch out.DefaultAction {
		case "exit", "direct", "drop":
		default:
			return ExitClientConfig{}, fmt.Errorf("default_action %q must be \"exit\", \"direct\", or \"drop\"", out.DefaultAction)
		}
		if out.DefaultEnabled && out.DefaultAction != "exit" {
			return ExitClientConfig{}, fmt.Errorf("default_enabled=true conflicts with default_action=%q", out.DefaultAction)
		}
		out.DefaultEnabled = (out.DefaultAction == "exit")
	}

	out.DirectMode = strings.TrimSpace(out.DirectMode)
	switch out.DirectMode {
	case "", "userspace", "os":
	default:
		return ExitClientConfig{}, fmt.Errorf("direct_mode %q must be \"userspace\" or \"os\"", out.DirectMode)
	}

	if out.FailoverInterval == 0 {
		out.FailoverInterval = defaultExitFailoverInterval
	} else if out.FailoverInterval < 0 {
		return ExitClientConfig{}, fmt.Errorf("failover_interval must be > 0, got %s", out.FailoverInterval)
	}
	if out.FailoverThreshold == 0 {
		out.FailoverThreshold = defaultExitFailoverThreshold
	} else if out.FailoverThreshold < 0 {
		return ExitClientConfig{}, fmt.Errorf("failover_threshold must be > 0, got %d", out.FailoverThreshold)
	}
	if out.StandbyWarmupInterval < 0 {
		return ExitClientConfig{}, fmt.Errorf("standby_warmup_interval must be >= 0, got %s", out.StandbyWarmupInterval)
	}
	if out.StandbyWarmupCount == 0 {
		out.StandbyWarmupCount = defaultExitStandbyWarmupCount
	} else if out.StandbyWarmupCount < 0 {
		return ExitClientConfig{}, fmt.Errorf("standby_warmup_count must be > 0, got %d", out.StandbyWarmupCount)
	} else if out.StandbyWarmupCount > maxExitStandbyWarmupCount {
		out.StandbyWarmupCount = maxExitStandbyWarmupCount
	}

	var err error
	if out.Exits, err = normalizeExitAddrSlice("exits", in.Exits, isSelf); err != nil {
		return ExitClientConfig{}, err
	}
	if out.BlockedExits, err = normalizeExitAddrSlice("blocked_exits", in.BlockedExits, isSelf); err != nil {
		return ExitClientConfig{}, err
	}

	if len(in.ExitGroups) > 0 {
		groupNames := make([]string, 0, len(in.ExitGroups))
		for name := range in.ExitGroups {
			groupNames = append(groupNames, name)
		}
		slices.Sort(groupNames)

		normGroups := make(map[string][]netip.Addr, len(in.ExitGroups))
		for _, rawName := range groupNames {
			name := strings.TrimSpace(rawName)
			if name == "" {
				return ExitClientConfig{}, errors.New("exit_groups: group name must not be empty")
			}
			if _, dup := normGroups[name]; dup {
				return ExitClientConfig{}, fmt.Errorf("exit_groups: duplicate group %q", name)
			}
			rawAddrs := in.ExitGroups[rawName]
			seen := make(map[netip.Addr]struct{}, len(rawAddrs))
			dedup := make([]netip.Addr, 0, len(rawAddrs))
			for i, raw := range rawAddrs {
				ip, err := validateExitAddr(raw, isSelf)
				if err != nil {
					return ExitClientConfig{}, fmt.Errorf("exit_groups.%s[%d]: %w", name, i, err)
				}
				if _, dup := seen[ip]; dup {
					continue
				}
				seen[ip] = struct{}{}
				dedup = append(dedup, ip)
			}
			normGroups[name] = dedup
		}
		out.ExitGroups = normGroups
	} else {
		out.ExitGroups = nil
	}

	if len(in.SplitRoutes) > 0 {
		seen := make(map[netip.Prefix]struct{}, len(in.SplitRoutes))
		routes := make([]ExitSplitRoute, 0, len(in.SplitRoutes))
		for i, r := range in.SplitRoutes {
			nr, err := validateSplitRoute(r, isSelf)
			if err != nil {
				return ExitClientConfig{}, fmt.Errorf("split_routes[%d]: %w", i, err)
			}
			if _, dup := seen[nr.CIDR]; dup {
				return ExitClientConfig{}, fmt.Errorf("split_routes[%d]: duplicate cidr %s", i, nr.CIDR)
			}
			seen[nr.CIDR] = struct{}{}
			routes = append(routes, nr)
		}
		out.SplitRoutes = routes
	} else {
		out.SplitRoutes = nil
	}

	if len(in.RouteSets) > 0 {
		seenNames := make(map[string]struct{}, len(in.RouteSets))
		routeSets := make([]ExitRouteSetConfig, 0, len(in.RouteSets))
		for i, rs := range in.RouteSets {
			nrs, err := validateRouteSet(rs, out.ExitGroups, isSelf)
			if err != nil {
				return ExitClientConfig{}, fmt.Errorf("route_sets[%d]: %w", i, err)
			}
			if _, dup := seenNames[nrs.Name]; dup {
				return ExitClientConfig{}, fmt.Errorf("route_sets[%d]: duplicate name %q", i, nrs.Name)
			}
			seenNames[nrs.Name] = struct{}{}
			routeSets = append(routeSets, nrs)
		}
		out.RouteSets = routeSets
	} else {
		out.RouteSets = nil
	}
	return out, nil
}

func validateRouteSet(rs ExitRouteSetConfig, exitGroups map[string][]netip.Addr, isSelf func(netip.Addr) bool) (ExitRouteSetConfig, error) {
	rs.Name = strings.TrimSpace(rs.Name)
	if rs.Name == "" {
		return ExitRouteSetConfig{}, errors.New("name is required")
	}
	rs.Type = strings.TrimSpace(rs.Type)
	switch rs.Type {
	case "cidr", "mmdb", "mixed", "domain":
	default:
		return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: type %q must be \"cidr\", \"mmdb\", \"mixed\", or \"domain\"", rs.Name, rs.Type)
	}
	rs.Path = strings.TrimSpace(rs.Path)
	rs.Asset = strings.TrimSpace(rs.Asset)
	if (rs.Path == "") == (rs.Asset == "") {
		return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: exactly one of path or asset must be set", rs.Name)
	}

	if len(rs.Countries) > 0 {
		if rs.Type != "mmdb" {
			return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: countries is not allowed for type %q", rs.Name, rs.Type)
		}
		seenC := make(map[string]struct{}, len(rs.Countries))
		countries := make([]string, 0, len(rs.Countries))
		for i, c := range rs.Countries {
			norm := strings.ToUpper(strings.TrimSpace(c))
			if norm == "" {
				return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: countries[%d] must not be empty", rs.Name, i)
			}
			if _, dup := seenC[norm]; dup {
				continue
			}
			seenC[norm] = struct{}{}
			countries = append(countries, norm)
		}
		rs.Countries = countries
	} else {
		if rs.Type == "mmdb" {
			return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: countries is required for type \"mmdb\"", rs.Name)
		}
		rs.Countries = nil
	}

	rs.Action = strings.TrimSpace(rs.Action)
	rs.ExitGroup = strings.TrimSpace(rs.ExitGroup)
	switch rs.Action {
	case "via":
		hasVia := len(rs.Via) > 0
		hasGroup := rs.ExitGroup != ""
		if hasVia == hasGroup {
			return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: action \"via\" requires exactly one of via or exit_group", rs.Name)
		}
		if hasVia {
			seenV := make(map[netip.Addr]struct{}, len(rs.Via))
			via := make([]netip.Addr, 0, len(rs.Via))
			for i, raw := range rs.Via {
				ip, err := validateExitAddr(raw, isSelf)
				if err != nil {
					return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: via[%d]: %w", rs.Name, i, err)
				}
				if _, dup := seenV[ip]; dup {
					continue
				}
				seenV[ip] = struct{}{}
				via = append(via, ip)
			}
			rs.Via = via
		} else {
			rs.Via = nil
			if _, ok := exitGroups[rs.ExitGroup]; !ok {
				return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: unknown exit_group %q", rs.Name, rs.ExitGroup)
			}
		}
	case "direct", "drop":
		if len(rs.Via) > 0 || rs.ExitGroup != "" {
			return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: action %q forbids via and exit_group", rs.Name, rs.Action)
		}
		rs.Via = nil
	default:
		return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: action %q must be \"via\", \"direct\", or \"drop\"", rs.Name, rs.Action)
	}

	if rs.WatchInterval < 0 {
		return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: watch_interval must be >= 0, got %s", rs.Name, rs.WatchInterval)
	}
	if rs.Bounds.MinPrefixes < 0 || rs.Bounds.MaxPrefixes < 0 || rs.Bounds.MinV4Bits < 0 || rs.Bounds.MinV6Bits < 0 {
		return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: bounds must be >= 0", rs.Name)
	}
	if rs.Bounds.MinPrefixes > 0 && rs.Bounds.MaxPrefixes > 0 && rs.Bounds.MinPrefixes > rs.Bounds.MaxPrefixes {
		return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: min_prefixes (%d) > max_prefixes (%d)", rs.Name, rs.Bounds.MinPrefixes, rs.Bounds.MaxPrefixes)
	}
	if rs.Bounds.MinV4Bits > 32 {
		return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: min_v4_bits (%d) > 32", rs.Name, rs.Bounds.MinV4Bits)
	}
	if rs.Bounds.MinV6Bits > 128 {
		return ExitRouteSetConfig{}, fmt.Errorf("route_set %q: min_v6_bits (%d) > 128", rs.Name, rs.Bounds.MinV6Bits)
	}
	return rs, nil
}

func cloneExitGroups(in map[string][]netip.Addr) map[string][]netip.Addr {
	if in == nil {
		return nil
	}
	out := make(map[string][]netip.Addr, len(in))
	for k, v := range in {
		if v == nil {
			out[k] = []netip.Addr{}
		} else {
			out[k] = slices.Clone(v)
		}
	}
	return out
}

func cloneExitRouteSets(in []ExitRouteSetConfig) []ExitRouteSetConfig {
	if in == nil {
		return nil
	}
	out := make([]ExitRouteSetConfig, len(in))
	for i, rs := range in {
		rs.Countries = slices.Clone(rs.Countries)
		rs.Via = slices.Clone(rs.Via)
		out[i] = rs
	}
	return out
}

func validateExitAddr(ip netip.Addr, isSelf func(netip.Addr) bool) (netip.Addr, error) {
	if !ip.IsValid() || ip.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("invalid exit IP %q", ip)
	}
	ip = ip.Unmap()
	if isSelf != nil && isSelf(ip) {
		return netip.Addr{}, fmt.Errorf("exit IP %s cannot be this node's own overlay address", ip)
	}
	return ip, nil
}

func buildBlockedExitSet(cfgBlocked, localBlocked []netip.Addr) map[netip.Addr]struct{} {
	if len(cfgBlocked) == 0 && len(localBlocked) == 0 {
		return nil
	}
	out := make(map[netip.Addr]struct{}, len(cfgBlocked)+len(localBlocked))
	for _, ip := range cfgBlocked {
		if ip.IsValid() {
			out[ip.Unmap()] = struct{}{}
		}
	}
	for _, ip := range localBlocked {
		if ip.IsValid() {
			out[ip.Unmap()] = struct{}{}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func blockedSetsEqual(a, b map[netip.Addr]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func filterUnblockedExits(exits []netip.Addr, blocked map[netip.Addr]struct{}) []netip.Addr {
	if len(exits) == 0 || len(blocked) == 0 {
		return exits
	}
	out := make([]netip.Addr, 0, len(exits))
	for _, ip := range exits {
		if !ip.IsValid() {
			continue
		}
		if _, isBlk := blocked[ip.Unmap()]; isBlk {
			continue
		}
		out = append(out, ip)
	}
	return out
}

func normalizeExitAddrSlice(field string, addrs []netip.Addr, isSelf func(netip.Addr) bool) ([]netip.Addr, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	dedup := make([]netip.Addr, 0, len(addrs))
	for i, raw := range addrs {
		ip, err := validateExitAddr(raw, isSelf)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", field, i, err)
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		dedup = append(dedup, ip)
	}
	return dedup, nil
}

func addrsToOptionalStrings(addrs []netip.Addr) []string {
	if len(addrs) == 0 {
		return nil
	}
	return addrsToStrings(addrs)
}

func mergeBlockedAddrLists(cfgBlocked, localBlocked []netip.Addr) []netip.Addr {
	if len(cfgBlocked) == 0 && len(localBlocked) == 0 {
		return nil
	}
	seen := make(map[netip.Addr]struct{}, len(cfgBlocked)+len(localBlocked))
	out := make([]netip.Addr, 0, len(cfgBlocked)+len(localBlocked))
	for _, ip := range cfgBlocked {
		if !ip.IsValid() {
			continue
		}
		u := ip.Unmap()
		if _, dup := seen[u]; !dup {
			seen[u] = struct{}{}
			out = append(out, u)
		}
	}
	for _, ip := range localBlocked {
		if !ip.IsValid() {
			continue
		}
		u := ip.Unmap()
		if _, dup := seen[u]; !dup {
			seen[u] = struct{}{}
			out = append(out, u)
		}
	}
	return out
}

func (ec *exitClient) effectiveBlockedSetLocked() map[netip.Addr]struct{} {
	return buildBlockedExitSet(ec.cfg.BlockedExits, ec.localBlockedExits)
}

func (ec *exitClient) isBlockedLocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	u := ip.Unmap()
	return slices.Contains(ec.cfg.BlockedExits, u) || slices.Contains(ec.localBlockedExits, u)
}

func validateSplitRoute(r ExitSplitRoute, isSelf func(netip.Addr) bool) (ExitSplitRoute, error) {
	if !r.CIDR.IsValid() {
		return ExitSplitRoute{}, errors.New("invalid cidr")
	}
	if r.CIDR.Addr().Is4In6() {
		return ExitSplitRoute{}, fmt.Errorf("cidr %s: IPv4-mapped IPv6 prefix is not allowed; use IPv4 CIDR", r.CIDR)
	}
	r.CIDR = r.CIDR.Masked()
	if r.Direct {
		if r.Via.IsValid() {
			return ExitSplitRoute{}, fmt.Errorf("cidr %s cannot set both direct=true and via=%s", r.CIDR, r.Via)
		}
		return r, nil
	}
	via, err := validateExitAddr(r.Via, isSelf)
	if err != nil {
		return ExitSplitRoute{}, fmt.Errorf("cidr %s requires direct=true or valid via: %w", r.CIDR, err)
	}
	r.Via = via
	return r, nil
}

// SetProbePortExit registers a temporary per-source-port exit override for
// internal probe/load-test traffic. Copy-on-write keeps RouteForPacket lock-free.
func (ec *exitClient) SetProbePortExit(srcPort uint16, exitIP netip.Addr) {
	if ec == nil || srcPort == 0 {
		return
	}
	exitIP = exitIP.Unmap()
	if !exitIP.IsValid() || exitIP.IsUnspecified() {
		ec.ClearProbePortExit(srcPort)
		return
	}
	ec.probePortMu.Lock()
	defer ec.probePortMu.Unlock()

	cur := ec.probePortOverrides.Load()
	n := 1
	if cur != nil {
		n = len(*cur) + 1
	}
	next := make(map[uint16]netip.Addr, n)
	if cur != nil {
		for k, v := range *cur {
			next[k] = v
		}
	}
	next[srcPort] = exitIP
	ec.probePortOverrides.Store(&next)
}

// ClearProbePortExit removes a previously registered probe port override and
// stores nil when the map becomes empty so hot-path checks stay a single nil test.
func (ec *exitClient) ClearProbePortExit(srcPort uint16) {
	if ec == nil || srcPort == 0 {
		return
	}
	ec.probePortMu.Lock()
	defer ec.probePortMu.Unlock()

	cur := ec.probePortOverrides.Load()
	if cur == nil {
		return
	}
	if _, ok := (*cur)[srcPort]; !ok {
		return
	}
	if len(*cur) <= 1 {
		ec.probePortOverrides.Store(nil)
		return
	}
	next := make(map[uint16]netip.Addr, len(*cur)-1)
	for k, v := range *cur {
		if k != srcPort {
			next[k] = v
		}
	}
	ec.probePortOverrides.Store(&next)
}

// ClearAllProbePorts removes all probe port overrides atomically.
func (ec *exitClient) ClearAllProbePorts() {
	if ec == nil {
		return
	}
	ec.probePortMu.Lock()
	ec.probePortOverrides.Store(nil)
	ec.probePortMu.Unlock()
}
