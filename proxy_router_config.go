package nebula

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/routetable"
)

const (
	defaultProxyRouterMaxConns        = 4096
	defaultProxyRouterDialTimeout     = 10 * time.Second
	defaultProxyRouterIdleTimeout     = 5 * time.Minute
	defaultProxyRouterFailureCooldown = 15 * time.Second
	defaultProxyRouterWarmInterval    = 20 * time.Second

	proxyRouterWarmStandbyLimit    = 2
	proxyRouterMaxFailoverAttempts = 3

	proxyRouterStrategyLowestRTT = "lowest_rtt"
	proxyRouterStrategyOrdered   = "ordered"

	proxyRouterActionDirect = "direct"
	proxyRouterActionDeny   = "deny"
	proxyRouterActionPool   = "pool"
)

var proxyRouterAllowedListenTable = mustBuildPrefixTable([]string{
	"127.0.0.0/8",
	"::1/128",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"fc00::/7",
})

// proxyRouterConfig holds startup and initial reloadable configuration for the
// embedded client-side proxy_router.
type proxyRouterConfig struct {
	Enabled     bool
	ListenOrder []string
	Policy      *proxyRouterPolicy
}

// proxyRouterPolicy holds the reloadable runtime policy for proxy_router.
// Instances are immutable once constructed and swapped via atomic.Pointer so
// connection handlers never take a lock.
type proxyRouterPolicy struct {
	pools             map[string]*proxyRouterPool
	poolOrder         []string
	routeSets         map[string]proxyRouterRouteSetConfig
	routeSetOrder     []string
	compiledRouteSets map[string]*proxyRouterCompiledRouteSet
	listeners         map[string]*proxyRouterListenerPolicy
	listenOrder       []string
	mark              int
	hasAllowList      bool
	allowTable        *bart.Lite
	denyTable         *bart.Lite
	maxConns          int
	dialTimeout       time.Duration
	idleTimeout       time.Duration
	failureCooldown   time.Duration
	releaseOnce       sync.Once
}

type proxyRouterRouteSetConfig struct {
	Name          string
	Type          string
	Path          string
	Asset         string
	Countries     []string
	WatchInterval time.Duration
	Optional      bool
	Bounds        routetable.CIDRBounds
}

type proxyRouterCompiledRouteSet struct {
	name     string
	optional bool
	loaded   bool
	handle   *routetable.Handle
	unsub    func()
}

type proxyRouterPool struct {
	name        string
	upstreams   []proxyRouterUpstream
	strategy    string
	warmStandby bool
}

type proxyRouterUpstream struct {
	addr     string
	addrPort netip.AddrPort
	ip       netip.Addr
	port     uint16
}

type proxyRouterListenerPolicy struct {
	listen        string
	defaultTarget proxyRouterRouteTarget
	rules         []proxyRouterRule
}

type proxyRouterRule struct {
	target          proxyRouterRouteTarget
	domains         []string
	cidrs           []netip.Prefix
	cidrTable       *bart.Lite
	routeSets       []string
	matchResolvedIP bool
}

type proxyRouterRouteTarget struct {
	action string // proxyRouterActionPool, proxyRouterActionDirect, or proxyRouterActionDeny
	pool   string
}

// statusProxyRouter reports live proxy_router state and counters for /status.json.
type statusProxyRouter struct {
	Enabled           bool                        `json:"enabled"`
	Listeners         []statusProxyRouterListener `json:"listeners"`
	Pools             []statusProxyRouterPool     `json:"pools"`
	ActiveConns       int64                       `json:"activeConns"`
	TotalConns        int64                       `json:"totalConns"`
	Socks5Conns       int64                       `json:"socks5Conns"`
	HTTPConnectConns  int64                       `json:"httpConnectConns"`
	DirectConns       int64                       `json:"directConns"`
	PoolConns         int64                       `json:"poolConns"`
	SelfShortCircuits int64                       `json:"selfShortCircuits"`
	Failovers         int64                       `json:"failovers"`
	Denied            int64                       `json:"denied"`
	Rejected          int64                       `json:"rejected"`
	DialErrors        int64                       `json:"dialErrors"`
	ProtocolErrors    int64                       `json:"protocolErrors"`
	PendingSync       bool                        `json:"pending_sync,omitempty"`
	BlockingRouteSets []string                    `json:"blocking_route_sets,omitempty"`
}

type statusProxyRouterListener struct {
	Listen        string `json:"listen"`
	DefaultPool   string `json:"defaultPool,omitempty"`
	DefaultAction string `json:"defaultAction,omitempty"`
	RuleCount     int    `json:"ruleCount"`
}

type statusProxyRouterPool struct {
	Name        string                      `json:"name"`
	Strategy    string                      `json:"strategy"`
	WarmStandby bool                        `json:"warmStandby"`
	SelfLocal   bool                        `json:"selfLocal"`
	Upstreams   []statusProxyRouterUpstream `json:"upstreams"`
}

type statusProxyRouterUpstream struct {
	Addr       string  `json:"addr"`
	Healthy    bool    `json:"healthy"`
	HasTunnel  bool    `json:"hasTunnel"`
	InCooldown bool    `json:"inCooldown"`
	RTTMs      float64 `json:"rttMs,omitempty"`
	LossPct    float64 `json:"lossPct,omitempty"`
	BulkState  string  `json:"bulkState,omitempty"`
}

// parseProxyRouterConfig parses and validates both startup-only and reloadable
// proxy_router settings. ownOverlayIPs contains this node's own overlay VPN IPs
// so listeners may bind to loopback, RFC1918, ULA, or own overlay VPN IPs.
func parseProxyRouterConfig(c *config.C, ownOverlayIPs []netip.Addr) (*proxyRouterConfig, error) {
	enabled, err := parseExitNatBool(c, "proxy_router.enabled", false)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return &proxyRouterConfig{Enabled: false}, nil
	}

	pol, err := parseProxyRouterPolicy(c, ownOverlayIPs)
	if err != nil {
		return nil, err
	}
	return &proxyRouterConfig{
		Enabled:     true,
		ListenOrder: append([]string(nil), pol.listenOrder...),
		Policy:      pol,
	}, nil
}

// parseProxyRouterPolicy parses and validates all proxy_router pools, listeners,
// rules, direct-path CIDR filters, mark, concurrency cap, and timeouts.
func parseProxyRouterPolicy(c *config.C, ownOverlayIPs []netip.Addr) (*proxyRouterPolicy, error) {
	p := &proxyRouterPolicy{
		maxConns:        defaultProxyRouterMaxConns,
		dialTimeout:     defaultProxyRouterDialTimeout,
		idleTimeout:     defaultProxyRouterIdleTimeout,
		failureCooldown: defaultProxyRouterFailureCooldown,
	}

	var err error
	if p.mark, err = parseExitNatNonNegInt(c, "proxy_router.mark", 0, 0); err != nil {
		return nil, err
	}
	if p.maxConns, err = parseExitNatPosInt(c, "proxy_router.max_conns", defaultProxyRouterMaxConns); err != nil {
		return nil, err
	}
	if p.dialTimeout, err = parseExitNatDuration(c, "proxy_router.dial_timeout", defaultProxyRouterDialTimeout); err != nil {
		return nil, err
	}
	if p.idleTimeout, err = parseExitNatDuration(c, "proxy_router.idle_timeout", defaultProxyRouterIdleTimeout); err != nil {
		return nil, err
	}
	if p.failureCooldown, err = parseExitNatDuration(c, "proxy_router.failure_cooldown", defaultProxyRouterFailureCooldown); err != nil {
		return nil, err
	}
	if err = parseProxyRouterCIDRs(c, p); err != nil {
		return nil, err
	}
	if p.pools, p.poolOrder, err = parseProxyRouterPools(c); err != nil {
		return nil, err
	}
	if p.routeSets, p.routeSetOrder, err = parseProxyRouterRouteSets(c); err != nil {
		return nil, err
	}
	if p.listeners, p.listenOrder, err = parseProxyRouterListeners(c, ownOverlayIPs, p.pools, p.routeSets); err != nil {
		return nil, err
	}
	return p, nil
}

func parseProxyRouterCIDRs(c *config.C, p *proxyRouterPolicy) error {
	allowCIDRs, err := c.GetStringSliceStrict("proxy_router.allow_cidrs")
	if err != nil {
		return err
	}
	if len(allowCIDRs) > 0 {
		tbl, _, err := parseExitNatAllowTable("proxy_router.allow_cidrs", allowCIDRs)
		if err != nil {
			return err
		}
		p.hasAllowList = true
		p.allowTable = tbl
	}

	// Distinguish omitted deny_cidrs (apply safe RFC1918/CGNAT/link-local/ULA defaults)
	// from an explicit empty list deny_cidrs: [] (only unconditional denies apply).
	if !c.IsSet("proxy_router.deny_cidrs") {
		p.denyTable = exitNatDefaultDenyTable
		return nil
	}
	denyCIDRs, err := c.GetStringSliceStrict("proxy_router.deny_cidrs")
	if err != nil {
		return err
	}
	tbl, err := parseExitNatPrefixTable("proxy_router.deny_cidrs", denyCIDRs)
	if err != nil {
		return err
	}
	p.denyTable = tbl
	return nil
}

func parseProxyRouterPools(c *config.C) (map[string]*proxyRouterPool, []string, error) {
	raw := c.Get("proxy_router.pools")
	if raw == nil {
		return make(map[string]*proxyRouterPool), nil, nil
	}
	rawMap, ok := raw.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("proxy_router.pools must be a map, got %T", raw)
	}

	names := make([]string, 0, len(rawMap))
	for name := range rawMap {
		names = append(names, name)
	}
	sort.Strings(names)

	pools := make(map[string]*proxyRouterPool, len(names))
	order := make([]string, 0, len(names))
	for _, rawName := range names {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return nil, nil, fmt.Errorf("proxy_router.pools contains an empty pool name")
		}
		if _, dup := pools[name]; dup {
			return nil, nil, fmt.Errorf("proxy_router.pools contains duplicate pool %q", name)
		}
		entry, ok := rawMap[rawName].(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("proxy_router.pools.%s must be a map, got %T", name, rawMap[rawName])
		}
		pool, err := parseProxyRouterPool(name, entry)
		if err != nil {
			return nil, nil, err
		}
		pools[name] = pool
		order = append(order, name)
	}
	return pools, order, nil
}

func parseProxyRouterPool(name string, entry map[string]any) (*proxyRouterPool, error) {
	rawUpstreams, exists := entry["upstreams"]
	if !exists || rawUpstreams == nil {
		return nil, fmt.Errorf("proxy_router.pools.%s.upstreams is required and must be non-empty", name)
	}
	upList, err := parseStrictStringSlice(fmt.Sprintf("proxy_router.pools.%s.upstreams", name), rawUpstreams)
	if err != nil {
		return nil, err
	}
	if len(upList) == 0 {
		return nil, fmt.Errorf("proxy_router.pools.%s.upstreams must not be empty", name)
	}

	upstreams := make([]proxyRouterUpstream, 0, len(upList))
	seen := make(map[netip.AddrPort]struct{}, len(upList))
	for i, rawAddr := range upList {
		u, err := parseProxyRouterUpstream(fmt.Sprintf("proxy_router.pools.%s.upstreams[%d]", name, i), rawAddr)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[u.addrPort]; dup {
			return nil, fmt.Errorf("proxy_router.pools.%s.upstreams[%d] duplicates upstream %s", name, i, u.addr)
		}
		seen[u.addrPort] = struct{}{}
		upstreams = append(upstreams, u)
	}

	strategy := proxyRouterStrategyLowestRTT
	if rawStrategy, ok := entry["strategy"]; ok && rawStrategy != nil {
		s, ok := rawStrategy.(string)
		if !ok {
			return nil, fmt.Errorf("proxy_router.pools.%s.strategy must be a string, got %T", name, rawStrategy)
		}
		s = strings.TrimSpace(s)
		switch s {
		case "", proxyRouterStrategyLowestRTT:
			strategy = proxyRouterStrategyLowestRTT
		case proxyRouterStrategyOrdered:
			strategy = proxyRouterStrategyOrdered
		default:
			return nil, fmt.Errorf("proxy_router.pools.%s.strategy %q is invalid (must be %q or %q)", name, s, proxyRouterStrategyLowestRTT, proxyRouterStrategyOrdered)
		}
	}

	warmStandby := true
	if rawWarm, ok := entry["warm_standby"]; ok && rawWarm != nil {
		b, err := parseBoolValue(fmt.Sprintf("proxy_router.pools.%s.warm_standby", name), rawWarm)
		if err != nil {
			return nil, err
		}
		warmStandby = b
	}

	return &proxyRouterPool{
		name:        name,
		upstreams:   upstreams,
		strategy:    strategy,
		warmStandby: warmStandby,
	}, nil
}

func parseProxyRouterUpstream(field, raw string) (proxyRouterUpstream, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return proxyRouterUpstream{}, fmt.Errorf("%s must not be empty", field)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return proxyRouterUpstream{}, fmt.Errorf("%s %q is not ip:port: %w", field, raw, err)
	}
	if host == "" {
		return proxyRouterUpstream{}, fmt.Errorf("%s %q must specify a literal IP address", field, raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return proxyRouterUpstream{}, fmt.Errorf("%s %q has invalid port %q (must be 1..65535)", field, raw, portStr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return proxyRouterUpstream{}, fmt.Errorf("%s %q host must be a literal IP address: %w", field, raw, err)
	}
	if addr.Zone() != "" {
		return proxyRouterUpstream{}, fmt.Errorf("%s %q must not contain an IPv6 zone", field, raw)
	}
	if addr.Is4In6() {
		return proxyRouterUpstream{}, fmt.Errorf("%s %q must not use an IPv4-mapped IPv6 address", field, raw)
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr == egressProxyIPv4Bcast {
		return proxyRouterUpstream{}, fmt.Errorf("%s %q must be a unicast upstream IP, not %s", field, raw, addr)
	}
	ap := netip.AddrPortFrom(addr, uint16(port))
	return proxyRouterUpstream{
		addr:     ap.String(),
		addrPort: ap,
		ip:       addr,
		port:     uint16(port),
	}, nil
}

func parseProxyRouterRouteSets(c *config.C) (map[string]proxyRouterRouteSetConfig, []string, error) {
	raw := c.Get("proxy_router.route_sets")
	if raw == nil {
		return nil, nil, nil
	}

	out := make(map[string]proxyRouterRouteSetConfig)
	var order []string

	switch v := raw.(type) {
	case map[string]any:
		rawNames := make([]string, 0, len(v))
		for rawName := range v {
			rawNames = append(rawNames, rawName)
		}
		sort.Strings(rawNames)
		for _, rawName := range rawNames {
			name := strings.TrimSpace(rawName)
			if name == "" {
				return nil, nil, fmt.Errorf("proxy_router.route_sets contains an empty route_set name")
			}
			if _, dup := out[name]; dup {
				return nil, nil, fmt.Errorf("proxy_router.route_sets contains duplicate route_set %q", name)
			}
			rm, ok := v[rawName].(map[string]any)
			if !ok {
				return nil, nil, fmt.Errorf("proxy_router.route_sets.%s must be a map, got %T", name, v[rawName])
			}
			rs, err := parseProxyRouterRouteSetEntry(fmt.Sprintf("proxy_router.route_sets.%s", name), name, rm)
			if err != nil {
				return nil, nil, err
			}
			out[name] = rs
			order = append(order, name)
		}
	case []any:
		for i, item := range v {
			rm, ok := item.(map[string]any)
			if !ok {
				return nil, nil, fmt.Errorf("proxy_router.route_sets[%d] must be a map, got %T", i, item)
			}
			rs, err := parseProxyRouterRouteSetEntry(fmt.Sprintf("proxy_router.route_sets[%d]", i), "", rm)
			if err != nil {
				return nil, nil, err
			}
			if _, dup := out[rs.Name]; dup {
				return nil, nil, fmt.Errorf("proxy_router.route_sets[%d]: duplicate name %q", i, rs.Name)
			}
			out[rs.Name] = rs
			order = append(order, rs.Name)
		}
	default:
		return nil, nil, fmt.Errorf("proxy_router.route_sets must be a map or list, got %T", raw)
	}

	if len(out) == 0 {
		return nil, nil, nil
	}
	return out, order, nil
}

func parseProxyRouterRouteSetEntry(field, mapKey string, rm map[string]any) (proxyRouterRouteSetConfig, error) {
	var rs proxyRouterRouteSetConfig

	if rawName, exists := rm["name"]; exists && rawName != nil {
		s, ok := rawName.(string)
		if !ok {
			return proxyRouterRouteSetConfig{}, fmt.Errorf("%s.name must be a string, got %T", field, rawName)
		}
		rs.Name = strings.TrimSpace(s)
	}
	if mapKey != "" {
		if rs.Name != "" && rs.Name != mapKey {
			return proxyRouterRouteSetConfig{}, fmt.Errorf("%s.name %q does not match map key %q", field, rs.Name, mapKey)
		}
		rs.Name = mapKey
	}
	if rs.Name == "" {
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: name is required", field)
	}

	if rawType, exists := rm["type"]; exists && rawType != nil {
		s, ok := rawType.(string)
		if !ok {
			return proxyRouterRouteSetConfig{}, fmt.Errorf("%s.type must be a string, got %T", field, rawType)
		}
		rs.Type = strings.TrimSpace(s)
	}
	switch rs.Type {
	case "cidr", "mmdb":
	default:
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: type %q must be \"cidr\" or \"mmdb\"", field, rs.Type)
	}

	if rawPath, exists := rm["path"]; exists && rawPath != nil {
		s, ok := rawPath.(string)
		if !ok {
			return proxyRouterRouteSetConfig{}, fmt.Errorf("%s.path must be a string, got %T", field, rawPath)
		}
		rs.Path = strings.TrimSpace(s)
	}
	if rawAsset, exists := rm["asset"]; exists && rawAsset != nil {
		s, ok := rawAsset.(string)
		if !ok {
			return proxyRouterRouteSetConfig{}, fmt.Errorf("%s.asset must be a string, got %T", field, rawAsset)
		}
		rs.Asset = strings.TrimSpace(s)
	}
	if (rs.Path == "") == (rs.Asset == "") {
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: exactly one of path or asset must be set", field)
	}

	if rawCountries, exists := rm["countries"]; exists && rawCountries != nil {
		countries, err := parseRouteSetStringSlice(field+".countries", rawCountries)
		if err != nil {
			return proxyRouterRouteSetConfig{}, err
		}
		rs.Countries = countries
	}
	if len(rs.Countries) > 0 {
		if rs.Type == "cidr" {
			return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: countries is not allowed for type \"cidr\"", field)
		}
		seenC := make(map[string]struct{}, len(rs.Countries))
		normCountries := make([]string, 0, len(rs.Countries))
		for i, c := range rs.Countries {
			norm := strings.ToUpper(strings.TrimSpace(c))
			if norm == "" {
				return proxyRouterRouteSetConfig{}, fmt.Errorf("%s.countries[%d] must not be empty", field, i)
			}
			if _, dup := seenC[norm]; dup {
				continue
			}
			seenC[norm] = struct{}{}
			normCountries = append(normCountries, norm)
		}
		rs.Countries = normCountries
	} else if rs.Type == "mmdb" {
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: countries is required for type \"mmdb\"", field)
	}

	if rawWI, exists := rm["watch_interval"]; exists && rawWI != nil {
		d, err := parseRouteSetNonNegDuration(field+".watch_interval", rawWI)
		if err != nil {
			return proxyRouterRouteSetConfig{}, err
		}
		rs.WatchInterval = d
	}

	if rawOpt, exists := rm["optional"]; exists && rawOpt != nil {
		b, err := parseBoolValue(field+".optional", rawOpt)
		if err != nil {
			return proxyRouterRouteSetConfig{}, err
		}
		rs.Optional = b
	}

	bounds, err := parseRouteSetBounds(rm)
	if err != nil {
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: %w", field, err)
	}
	if bounds.MinPrefixes < 0 || bounds.MaxPrefixes < 0 || bounds.MinV4Bits < 0 || bounds.MinV6Bits < 0 {
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: bounds must be >= 0", field)
	}
	if bounds.MinPrefixes > 0 && bounds.MaxPrefixes > 0 && bounds.MinPrefixes > bounds.MaxPrefixes {
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: min_prefixes (%d) > max_prefixes (%d)", field, bounds.MinPrefixes, bounds.MaxPrefixes)
	}
	if bounds.MinV4Bits > 32 {
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: min_v4_bits (%d) > 32", field, bounds.MinV4Bits)
	}
	if bounds.MinV6Bits > 128 {
		return proxyRouterRouteSetConfig{}, fmt.Errorf("%s: min_v6_bits (%d) > 128", field, bounds.MinV6Bits)
	}
	rs.Bounds = bounds
	return rs, nil
}

func parseProxyRouterListeners(c *config.C, ownOverlayIPs []netip.Addr, pools map[string]*proxyRouterPool, routeSets map[string]proxyRouterRouteSetConfig) (map[string]*proxyRouterListenerPolicy, []string, error) {
	raw := c.Get("proxy_router.listeners")
	if raw == nil {
		return nil, nil, fmt.Errorf("proxy_router.listeners is required and must be non-empty when proxy_router.enabled is true")
	}
	rawList, ok := raw.([]any)
	if !ok {
		return nil, nil, fmt.Errorf("proxy_router.listeners must be a list, got %T", raw)
	}
	if len(rawList) == 0 {
		return nil, nil, fmt.Errorf("proxy_router.listeners must not be empty when proxy_router.enabled is true")
	}

	listeners := make(map[string]*proxyRouterListenerPolicy, len(rawList))
	order := make([]string, 0, len(rawList))
	for i, item := range rawList {
		em, ok := item.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("proxy_router.listeners[%d] must be a map, got %T", i, item)
		}
		lp, err := parseProxyRouterListener(i, em, ownOverlayIPs, pools, routeSets)
		if err != nil {
			return nil, nil, err
		}
		if _, dup := listeners[lp.listen]; dup {
			return nil, nil, fmt.Errorf("proxy_router.listeners[%d] duplicates listen address %q", i, lp.listen)
		}
		listeners[lp.listen] = lp
		order = append(order, lp.listen)
	}
	return listeners, order, nil
}

func parseProxyRouterListener(idx int, em map[string]any, ownOverlayIPs []netip.Addr, pools map[string]*proxyRouterPool, routeSets map[string]proxyRouterRouteSetConfig) (*proxyRouterListenerPolicy, error) {
	prefix := fmt.Sprintf("proxy_router.listeners[%d]", idx)
	rawListen, exists := em["listen"]
	if !exists || rawListen == nil {
		return nil, fmt.Errorf("%s.listen is required", prefix)
	}
	listenStr, ok := rawListen.(string)
	if !ok {
		return nil, fmt.Errorf("%s.listen must be a string, got %T", prefix, rawListen)
	}
	listen, err := parseProxyRouterListen(prefix+".listen", listenStr, ownOverlayIPs)
	if err != nil {
		return nil, err
	}

	var defaultPool string
	hasDefaultPool := false
	if rawPool, exists := em["default_pool"]; exists && rawPool != nil {
		s, ok := rawPool.(string)
		if !ok {
			return nil, fmt.Errorf("%s.default_pool must be a string, got %T", prefix, rawPool)
		}
		defaultPool = strings.TrimSpace(s)
		if defaultPool != "" {
			hasDefaultPool = true
		}
	}

	var defaultAction string
	hasDefaultAction := false
	if rawAction, exists := em["default_action"]; exists && rawAction != nil {
		s, ok := rawAction.(string)
		if !ok {
			return nil, fmt.Errorf("%s.default_action must be a string, got %T", prefix, rawAction)
		}
		defaultAction = strings.TrimSpace(s)
		if defaultAction != "" {
			hasDefaultAction = true
		}
	}

	if hasDefaultPool && hasDefaultAction {
		return nil, fmt.Errorf("%s: default_pool and default_action are mutually exclusive", prefix)
	}

	var defaultTarget proxyRouterRouteTarget
	if hasDefaultPool {
		if _, ok := pools[defaultPool]; !ok {
			return nil, fmt.Errorf("%s.default_pool references unknown pool %q", prefix, defaultPool)
		}
		defaultTarget = proxyRouterRouteTarget{
			action: proxyRouterActionPool,
			pool:   defaultPool,
		}
	} else {
		if !hasDefaultAction {
			defaultAction = proxyRouterActionDeny
		}
		switch defaultAction {
		case proxyRouterActionDirect, proxyRouterActionDeny:
			defaultTarget = proxyRouterRouteTarget{action: defaultAction}
		default:
			return nil, fmt.Errorf("%s.default_action %q is invalid (must be %q or %q)", prefix, defaultAction, proxyRouterActionDirect, proxyRouterActionDeny)
		}
	}

	var rules []proxyRouterRule
	if rawRules, exists := em["rules"]; exists && rawRules != nil {
		ruleList, ok := rawRules.([]any)
		if !ok {
			return nil, fmt.Errorf("%s.rules must be a list, got %T", prefix, rawRules)
		}
		rules = make([]proxyRouterRule, 0, len(ruleList))
		for ri, rItem := range ruleList {
			rm, ok := rItem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s.rules[%d] must be a map, got %T", prefix, ri, rItem)
			}
			rule, err := parseProxyRouterRule(fmt.Sprintf("%s.rules[%d]", prefix, ri), rm, pools, routeSets)
			if err != nil {
				return nil, err
			}
			rules = append(rules, rule)
		}
	}

	return &proxyRouterListenerPolicy{
		listen:        listen,
		defaultTarget: defaultTarget,
		rules:         rules,
	}, nil
}

func parseProxyRouterRule(prefix string, rm map[string]any, pools map[string]*proxyRouterPool, definedRouteSets map[string]proxyRouterRouteSetConfig) (proxyRouterRule, error) {
	var poolName string
	hasPool := false
	if rawPool, exists := rm["pool"]; exists && rawPool != nil {
		s, ok := rawPool.(string)
		if !ok {
			return proxyRouterRule{}, fmt.Errorf("%s.pool must be a string, got %T", prefix, rawPool)
		}
		poolName = strings.TrimSpace(s)
		if poolName != "" {
			hasPool = true
		}
	}

	var action string
	hasAction := false
	if rawAction, exists := rm["action"]; exists && rawAction != nil {
		s, ok := rawAction.(string)
		if !ok {
			return proxyRouterRule{}, fmt.Errorf("%s.action must be a string, got %T", prefix, rawAction)
		}
		action = strings.TrimSpace(s)
		if action != "" {
			hasAction = true
		}
	}

	if hasPool == hasAction {
		return proxyRouterRule{}, fmt.Errorf("%s: exactly one of pool or action must be specified", prefix)
	}

	var target proxyRouterRouteTarget
	if hasPool {
		if _, ok := pools[poolName]; !ok {
			return proxyRouterRule{}, fmt.Errorf("%s.pool references unknown pool %q", prefix, poolName)
		}
		target = proxyRouterRouteTarget{
			action: proxyRouterActionPool,
			pool:   poolName,
		}
	} else {
		switch action {
		case proxyRouterActionDirect, proxyRouterActionDeny:
			target = proxyRouterRouteTarget{action: action}
		default:
			return proxyRouterRule{}, fmt.Errorf("%s.action %q is invalid (must be %q or %q)", prefix, action, proxyRouterActionDirect, proxyRouterActionDeny)
		}
	}

	rawDomains, domainsSet := rm["domains"]
	domainsPresent := domainsSet && rawDomains != nil
	rawCIDRs, cidrsSet := rm["cidrs"]
	cidrsPresent := cidrsSet && rawCIDRs != nil
	rawRouteSets, routeSetsSet := rm["route_sets"]
	routeSetsPresent := routeSetsSet && rawRouteSets != nil

	if domainsPresent && (cidrsPresent || routeSetsPresent) {
		return proxyRouterRule{}, fmt.Errorf("%s: domains cannot be combined with cidrs or route_sets", prefix)
	}

	matchResolvedIP := false
	if rawMatchResolved, exists := rm["match_resolved_ip"]; exists && rawMatchResolved != nil {
		b, err := parseBoolValue(prefix+".match_resolved_ip", rawMatchResolved)
		if err != nil {
			return proxyRouterRule{}, err
		}
		matchResolvedIP = b
	}
	if domainsPresent && matchResolvedIP {
		return proxyRouterRule{}, fmt.Errorf("%s: match_resolved_ip is not allowed with domains", prefix)
	}

	var domains []string
	if domainsPresent {
		domainList, err := parseStrictStringSlice(prefix+".domains", rawDomains)
		if err != nil {
			return proxyRouterRule{}, err
		}
		if len(domainList) == 0 {
			return proxyRouterRule{}, fmt.Errorf("%s.domains must not be empty", prefix)
		}
		domains = make([]string, 0, len(domainList))
		seen := make(map[string]struct{}, len(domainList))
		for di, d := range domainList {
			norm, err := normalizeProxyRouterDomainRule(d)
			if err != nil {
				return proxyRouterRule{}, fmt.Errorf("%s.domains[%d] %q: %w", prefix, di, d, err)
			}
			if _, dup := seen[norm]; dup {
				continue
			}
			seen[norm] = struct{}{}
			domains = append(domains, norm)
		}
	}

	var cidrs []netip.Prefix
	var cidrTable *bart.Lite
	if cidrsPresent {
		cidrList, err := parseStrictStringSlice(prefix+".cidrs", rawCIDRs)
		if err != nil {
			return proxyRouterRule{}, err
		}
		if len(cidrList) == 0 && !routeSetsPresent {
			return proxyRouterRule{}, fmt.Errorf("%s.cidrs must not be empty", prefix)
		}
		if len(cidrList) > 0 {
			cidrs, cidrTable, err = parseProxyRouterRuleCIDRs(prefix+".cidrs", cidrList)
			if err != nil {
				return proxyRouterRule{}, err
			}
		}
	}

	var ruleRouteSets []string
	if routeSetsPresent {
		rsList, err := parseStrictStringSlice(prefix+".route_sets", rawRouteSets)
		if err != nil {
			return proxyRouterRule{}, err
		}
		if len(rsList) == 0 && len(cidrs) == 0 {
			return proxyRouterRule{}, fmt.Errorf("%s.route_sets must not be empty", prefix)
		}
		ruleRouteSets = make([]string, 0, len(rsList))
		seenRS := make(map[string]struct{}, len(rsList))
		for ri, rawRS := range rsList {
			name := strings.TrimSpace(rawRS)
			if name == "" {
				return proxyRouterRule{}, fmt.Errorf("%s.route_sets[%d] must not be empty", prefix, ri)
			}
			if _, ok := definedRouteSets[name]; !ok {
				return proxyRouterRule{}, fmt.Errorf("%s.route_sets[%d] references unknown route_set %q", prefix, ri, name)
			}
			if _, dup := seenRS[name]; dup {
				continue
			}
			seenRS[name] = struct{}{}
			ruleRouteSets = append(ruleRouteSets, name)
		}
	}

	if len(domains) == 0 && len(cidrs) == 0 && len(ruleRouteSets) == 0 {
		return proxyRouterRule{}, fmt.Errorf("%s: must specify domains, cidrs, or route_sets", prefix)
	}

	return proxyRouterRule{
		target:          target,
		domains:         domains,
		cidrs:           cidrs,
		cidrTable:       cidrTable,
		routeSets:       ruleRouteSets,
		matchResolvedIP: matchResolvedIP,
	}, nil
}

func parseProxyRouterRuleCIDRs(field string, rawList []string) ([]netip.Prefix, *bart.Lite, error) {
	tbl := new(bart.Lite)
	out := make([]netip.Prefix, 0, len(rawList))
	for i, raw := range rawList {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, nil, fmt.Errorf("%s[%d] must not be empty", field, i)
		}
		var p netip.Prefix
		var err error
		if strings.Contains(s, "/") {
			p, err = netip.ParsePrefix(s)
		} else {
			var ip netip.Addr
			ip, err = netip.ParseAddr(s)
			if err == nil {
				if ip.Zone() != "" {
					return nil, nil, fmt.Errorf("%s[%d] %q must not contain an IPv6 zone", field, i, raw)
				}
				if ip.Is4() {
					p = netip.PrefixFrom(ip, 32)
				} else {
					p = netip.PrefixFrom(ip, 128)
				}
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s[%d] %q: %w", field, i, raw, err)
		}
		if p.Addr().Zone() != "" {
			return nil, nil, fmt.Errorf("%s[%d] %q must not contain an IPv6 zone", field, i, raw)
		}
		if p.Addr().Is4In6() {
			return nil, nil, fmt.Errorf("%s[%d] %q: IPv4-mapped IPv6 prefix is not allowed; use IPv4 CIDR", field, i, raw)
		}
		masked := p.Masked()
		tbl.Insert(masked)
		out = append(out, masked)
	}
	return out, tbl, nil
}

// parseProxyRouterListen validates that raw is a literal IP:port bound strictly
// to loopback (127.0.0.0/8, ::1), RFC1918 (10/8, 172.16/12, 192.168/16),
// ULA (fc00::/7), or one of this node's own overlay VPN IPs.
func parseProxyRouterListen(field, raw string, ownOverlayIPs []netip.Addr) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%s must not be empty", field)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("%s %q is not host:port: %w", field, raw, err)
	}
	if host == "" {
		return "", fmt.Errorf("%s %q must specify an explicit private/loopback/overlay IP, not a wildcard", field, raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("%s %q has invalid port %q (must be 1..65535)", field, raw, portStr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("%s %q host must be a literal IP address: %w", field, raw, err)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("%s %q must not contain an IPv6 zone", field, raw)
	}
	if addr.Is4In6() {
		return "", fmt.Errorf("%s %q must not use an IPv4-mapped IPv6 address", field, raw)
	}
	if addr.IsUnspecified() {
		return "", fmt.Errorf("%s %q must not bind to wildcard address %s", field, raw, addr)
	}
	if addr.IsMulticast() || addr == egressProxyIPv4Bcast {
		return "", fmt.Errorf("%s %q must not bind to multicast/broadcast address %s", field, raw, addr)
	}

	allowed := proxyRouterAllowedListenTable.Contains(addr)
	if !allowed {
		for _, own := range ownOverlayIPs {
			if own.IsValid() && addr == own.Unmap() {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return "", fmt.Errorf("%s %q must bind to loopback, RFC1918, ULA, or an own overlay VPN IP (public/non-private IP %s is rejected)", field, raw, addr)
	}
	return netip.AddrPortFrom(addr, uint16(port)).String(), nil
}

func normalizeProxyRouterDomainRule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".")
	s = strings.ToLower(s)
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("domain must be 1..253 characters")
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return "", fmt.Errorf("domain contains empty label")
	}
	if strings.ContainsAny(s, " \t\r\n\x00/*:%") {
		return "", fmt.Errorf("domain contains invalid characters")
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("domain label length must be 1..63")
		}
	}
	return s, nil
}

func normalizeProxyRouterHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// matchProxyRouterDomain reports whether normalized host matches normalized
// domain suffix at a DNS label boundary ("vk.com" matches "vk.com" and
// "api.vk.com", never "evilvk.com").
func matchProxyRouterDomain(normHost, normSuffix string) bool {
	if normHost == "" || normSuffix == "" {
		return false
	}
	if normHost == normSuffix {
		return true
	}
	if len(normHost) > len(normSuffix) && strings.HasSuffix(normHost, normSuffix) {
		return normHost[len(normHost)-len(normSuffix)-1] == '.'
	}
	return false
}

func (r *proxyRouterRule) matchesDomain(normHost string) bool {
	if r == nil || len(r.domains) == 0 {
		return false
	}
	for _, suffix := range r.domains {
		if matchProxyRouterDomain(normHost, suffix) {
			return true
		}
	}
	return false
}

func (r *proxyRouterRule) matchesIP(ip netip.Addr, compiled map[string]*proxyRouterCompiledRouteSet) bool {
	if r == nil || !ip.IsValid() {
		return false
	}
	u := ip.Unmap()
	if r.cidrTable != nil && r.cidrTable.Contains(u) {
		return true
	}
	for _, rsName := range r.routeSets {
		if crs := compiled[rsName]; crs != nil && crs.loaded && crs.handle != nil && crs.handle.Contains(u) {
			return true
		}
	}
	return false
}

func (r *proxyRouterRule) hasLoadedRouteSet(compiled map[string]*proxyRouterCompiledRouteSet) bool {
	if r == nil {
		return false
	}
	for _, rsName := range r.routeSets {
		if crs := compiled[rsName]; crs != nil && crs.loaded && crs.handle != nil {
			return true
		}
	}
	return false
}

func (r *proxyRouterRule) hasBlockingUnloadedRouteSet(compiled map[string]*proxyRouterCompiledRouteSet) bool {
	if r == nil {
		return false
	}
	for _, rsName := range r.routeSets {
		crs := compiled[rsName]
		if crs == nil || (!crs.loaded && !crs.optional) {
			return true
		}
	}
	return false
}

func (p *proxyRouterPolicy) cloneForRouteSetRecompile() *proxyRouterPolicy {
	if p == nil {
		return nil
	}
	cp := &proxyRouterPolicy{
		pools:           p.pools,
		poolOrder:       p.poolOrder,
		routeSetOrder:   slices.Clone(p.routeSetOrder),
		listeners:       p.listeners,
		listenOrder:     p.listenOrder,
		mark:            p.mark,
		hasAllowList:    p.hasAllowList,
		allowTable:      p.allowTable,
		denyTable:       p.denyTable,
		maxConns:        p.maxConns,
		dialTimeout:     p.dialTimeout,
		idleTimeout:     p.idleTimeout,
		failureCooldown: p.failureCooldown,
	}
	if len(p.routeSets) > 0 {
		cp.routeSets = make(map[string]proxyRouterRouteSetConfig, len(p.routeSets))
		for k, rs := range p.routeSets {
			rs.Countries = slices.Clone(rs.Countries)
			cp.routeSets[k] = rs
		}
	}
	return cp
}

func (p *proxyRouterPolicy) releaseRouteSets() {
	if p == nil || len(p.compiledRouteSets) == 0 {
		return
	}
	p.releaseOnce.Do(func() {
		for _, crs := range p.compiledRouteSets {
			if crs == nil {
				continue
			}
			if crs.unsub != nil {
				crs.unsub()
			}
			if crs.handle != nil {
				crs.handle.Release()
			}
		}
	})
}

func (p *proxyRouterPolicy) blockingRouteSets() []string {
	if p == nil || len(p.routeSets) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, lp := range p.listeners {
		if lp == nil {
			continue
		}
		for i := range lp.rules {
			rule := &lp.rules[i]
			if rule.target.action == proxyRouterActionDirect {
				continue
			}
			for _, rsName := range rule.routeSets {
				crs := p.compiledRouteSets[rsName]
				if crs != nil && (crs.loaded || crs.optional) {
					continue
				}
				if rsCfg, ok := p.routeSets[rsName]; ok && rsCfg.Optional {
					continue
				}
				if _, dup := seen[rsName]; dup {
					continue
				}
				seen[rsName] = struct{}{}
				out = append(out, rsName)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (lp *proxyRouterListenerPolicy) route(host string, isDomain bool) proxyRouterRouteTarget {
	if isDomain {
		normHost := normalizeProxyRouterHost(host)
		for _, rule := range lp.rules {
			if rule.matchesDomain(normHost) {
				return rule.target
			}
		}
	}
	return lp.defaultTarget
}

func (p *proxyRouterPolicy) hasWarmStandby() bool {
	if p == nil {
		return false
	}
	for _, pool := range p.pools {
		if pool.warmStandby {
			return true
		}
	}
	return false
}

func parseStrictStringSlice(field string, raw any) ([]string, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a list of strings, got %T", field, raw)
	}
	out := make([]string, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be a string, got %T", field, i, item)
		}
		out[i] = s
	}
	return out, nil
}

func parseBoolValue(field string, raw any) (bool, error) {
	if b, ok := config.AsBool(raw); ok {
		return b, nil
	}
	if s, ok := raw.(string); ok {
		if b, err := strconv.ParseBool(s); err == nil {
			return b, nil
		}
	}
	return false, fmt.Errorf("%s must be a boolean, got %v", field, raw)
}
