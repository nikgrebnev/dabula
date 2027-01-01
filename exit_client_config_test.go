package nebula

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/controlplane"
	"github.com/slackhq/nebula/routetable"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExitClient_IsDefaultActionActive(t *testing.T) {
	assert.False(t, isDefaultActionActive(""))
	assert.False(t, isDefaultActionActive("drop"))
	assert.False(t, isDefaultActionActive("unknown"))
	assert.True(t, isDefaultActionActive("exit"))
	assert.True(t, isDefaultActionActive("direct"))
}

func TestExitClient_DefaultActionAndExplicitConfig(t *testing.T) {
	t.Run("yaml mutual exclusion and mapping", func(t *testing.T) {
		cases := []struct {
			name         string
			yaml         string
			wantErr      string
			wantEnabled  bool
			wantAction   string
			wantExplicit bool
			wantDirect   string
		}{
			{
				name:         "omitted section",
				yaml:         "pki: {}\n",
				wantEnabled:  false,
				wantAction:   "drop",
				wantExplicit: false,
			},
			{
				name:         "default_enabled false",
				yaml:         "exit_client:\n  default_enabled: false\n",
				wantEnabled:  false,
				wantAction:   "drop",
				wantExplicit: false,
			},
			{
				name:         "default_enabled true",
				yaml:         "exit_client:\n  default_enabled: true\n",
				wantEnabled:  true,
				wantAction:   "exit",
				wantExplicit: false,
			},
			{
				name:         "explicit default_action drop",
				yaml:         "exit_client:\n  default_action: drop\n",
				wantEnabled:  false,
				wantAction:   "drop",
				wantExplicit: true,
			},
			{
				name:         "explicit default_action direct with userspace direct_mode",
				yaml:         "exit_client:\n  default_action: direct\n  direct_mode: userspace\n",
				wantEnabled:  false,
				wantAction:   "direct",
				wantExplicit: true,
				wantDirect:   "userspace",
			},
			{
				name:         "explicit default_action exit with os direct_mode",
				yaml:         "exit_client:\n  default_action: exit\n  direct_mode: os\n",
				wantEnabled:  true,
				wantAction:   "exit",
				wantExplicit: true,
				wantDirect:   "os",
			},
			{
				name:    "both default_enabled and default_action rejected",
				yaml:    "exit_client:\n  default_enabled: false\n  default_action: drop\n",
				wantErr: "mutually exclusive",
			},
			{
				name:    "both default_enabled true and default_action exit rejected",
				yaml:    "exit_client:\n  default_enabled: true\n  default_action: exit\n",
				wantErr: "mutually exclusive",
			},
			{
				name:    "invalid default_action rejected",
				yaml:    "exit_client:\n  default_action: bypass\n",
				wantErr: "default_action",
			},
			{
				name:    "empty default_action rejected",
				yaml:    "exit_client:\n  default_action: \"\"\n",
				wantErr: "default_action",
			},
			{
				name:    "invalid direct_mode rejected",
				yaml:    "exit_client:\n  direct_mode: kernel\n",
				wantErr: "direct_mode",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := config.NewC(test.NewLogger())
				require.NoError(t, c.LoadString(tc.yaml))
				cfg, err := parseExitClientConfig(c)
				if tc.wantErr != "" {
					require.Error(t, err)
					assert.Contains(t, err.Error(), tc.wantErr)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tc.wantEnabled, cfg.DefaultEnabled)
				assert.Equal(t, tc.wantAction, cfg.DefaultAction)
				assert.Equal(t, tc.wantExplicit, cfg.DefaultActionExplicit)
				assert.Equal(t, tc.wantDirect, cfg.DirectMode)
			})
		}
	})

	t.Run("struct literal normalization compatibility", func(t *testing.T) {
		cfg, err := normalizeExitClientConfig(ExitClientConfig{DefaultEnabled: true}, nil)
		require.NoError(t, err)
		assert.True(t, cfg.DefaultEnabled)
		assert.Equal(t, "exit", cfg.DefaultAction)

		cfg, err = normalizeExitClientConfig(ExitClientConfig{DefaultAction: "direct"}, nil)
		require.NoError(t, err)
		assert.False(t, cfg.DefaultEnabled)
		assert.Equal(t, "direct", cfg.DefaultAction)

		_, err = normalizeExitClientConfig(ExitClientConfig{DefaultEnabled: true, DefaultAction: "direct"}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "conflicts")
	})

	t.Run("ReloadConfig preserves DefaultActionExplicit and Configure mutual exclusion", func(t *testing.T) {
		now := time.Unix(1700003000, 0)
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString("exit_client:\n  default_enabled: false\n"))
		initial, err := parseExitClientConfig(c)
		require.NoError(t, err)

		ec, err := newExitClient(exitClientOptions{
			Config: initial,
			Logger: test.NewLogger(),
			Now:    func() time.Time { return now },
		})
		require.NoError(t, err)
		c.RegisterReloadCallback(ec.ReloadConfig)

		snap := ec.Snapshot(now)
		assert.Equal(t, "drop", snap.DefaultAction)
		assert.False(t, snap.DefaultActionExplicit)
		assert.Equal(t, uint64(0), snap.Gen)

		// Reload with default_enabled: false keeps DefaultActionExplicit == false.
		res := c.ReloadConfigString("exit_client:\n  default_enabled: false\n  exits:\n    - 10.42.0.10\n")
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		snap = ec.Snapshot(now)
		assert.Equal(t, "drop", snap.DefaultAction)
		assert.False(t, snap.DefaultActionExplicit)
		assert.Equal(t, uint64(1), snap.Gen)

		// Reload with explicit default_action: drop sets DefaultActionExplicit == true.
		res = c.ReloadConfigString("exit_client:\n  default_action: drop\n  exits:\n    - 10.42.0.10\n")
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		snap = ec.Snapshot(now)
		assert.Equal(t, "drop", snap.DefaultAction)
		assert.True(t, snap.DefaultActionExplicit)
		assert.Equal(t, uint64(2), snap.Gen)

		// Reload back to default_enabled: false clears DefaultActionExplicit back to false.
		res = c.ReloadConfigString("exit_client:\n  default_enabled: false\n")
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		snap = ec.Snapshot(now)
		assert.Equal(t, "drop", snap.DefaultAction)
		assert.False(t, snap.DefaultActionExplicit)
		assert.Equal(t, uint64(3), snap.Gen)

		// Configure rejects both DefaultEnabled and DefaultAction set together.
		de := true
		da := "direct"
		err = ec.Configure(ExitClientUpdate{
			DefaultEnabled: &de,
			DefaultAction:  &da,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "mutually exclusive")
		assert.Equal(t, uint64(3), ec.Snapshot(now).Gen)

		// Configure with DefaultAction: "direct" transitions cleanly even if previously DefaultEnabled was true.
		exitAct := "exit"
		require.NoError(t, ec.Configure(ExitClientUpdate{DefaultAction: &exitAct}))
		assert.True(t, ec.Snapshot(now).DefaultEnabled)
		require.NoError(t, ec.Configure(ExitClientUpdate{DefaultAction: &da}))
		snap = ec.Snapshot(now)
		assert.False(t, snap.DefaultEnabled)
		assert.Equal(t, "direct", snap.DefaultAction)
		assert.True(t, snap.DefaultActionExplicit)
	})
}

func TestExitClient_ExitGroupsAndRouteSetsConfig(t *testing.T) {
	t.Run("valid yaml with empty exit_group and route_sets does not open files", func(t *testing.T) {
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString(`
exit_client:
  default_action: direct
  exit_groups:
    eu:
      - 10.42.0.10
      - 10.42.0.11
      - 10.42.0.10
    empty-after-self-filter: []
  route_sets:
    - name: ru-direct
      type: mmdb
      asset: country-mmdb
      countries: ["ru", "BY", "ru"]
      action: direct
      watch_interval: 30s
      optional: true
    - name: work-cidrs
      type: cidr
      path: /nonexistent/path/work.txt
      action: via
      via:
        - 10.42.0.12
      bounds:
        min_prefixes: 1
        max_prefixes: 1000
        min_v4_bits: 8
        min_v6_bits: 32
    - name: empty-group-route
      type: cidr
      path: /nonexistent/path/empty.txt
      action: via
      exit_group: empty-after-self-filter
      watch_interval: 0
      min_prefixes: 2
      max_prefixes: 50
    - name: blocked
      type: cidr
      asset: blocklist
      action: drop
`))
		cfg, err := parseExitClientConfig(c)
		require.NoError(t, err)
		assert.Equal(t, "direct", cfg.DefaultAction)
		assert.True(t, cfg.DefaultActionExplicit)

		require.Contains(t, cfg.ExitGroups, "eu")
		assert.Equal(t, []netip.Addr{
			netip.MustParseAddr("10.42.0.10"),
			netip.MustParseAddr("10.42.0.11"),
		}, cfg.ExitGroups["eu"])
		emptyGrp, hasEmpty := cfg.ExitGroups["empty-after-self-filter"]
		require.True(t, hasEmpty)
		assert.Empty(t, emptyGrp)

		require.Len(t, cfg.RouteSets, 4)
		assert.Equal(t, "ru-direct", cfg.RouteSets[0].Name)
		assert.Equal(t, []string{"RU", "BY"}, cfg.RouteSets[0].Countries)
		assert.Equal(t, 30*time.Second, cfg.RouteSets[0].WatchInterval)
		assert.True(t, cfg.RouteSets[0].Optional)

		assert.Equal(t, routetable.CIDRBounds{
			MinPrefixes: 1,
			MaxPrefixes: 1000,
			MinV4Bits:   8,
			MinV6Bits:   32,
		}, cfg.RouteSets[1].Bounds)
		assert.Equal(t, "empty-after-self-filter", cfg.RouteSets[2].ExitGroup)
		assert.Equal(t, routetable.CIDRBounds{MinPrefixes: 2, MaxPrefixes: 50}, cfg.RouteSets[2].Bounds)
	})

	t.Run("invalid exit_groups and route_sets combinations rejected", func(t *testing.T) {
		cases := []struct {
			name    string
			yaml    string
			wantErr string
		}{
			{
				name:    "invalid ip in exit_groups",
				yaml:    "exit_client:\n  exit_groups:\n    eu: [not-an-ip]\n",
				wantErr: "exit_groups.eu",
			},
			{
				name:    "non-list in exit_groups",
				yaml:    "exit_client:\n  exit_groups:\n    eu: 10.42.0.10\n",
				wantErr: "must be a list",
			},
			{
				name:    "duplicate route_set name",
				yaml:    "exit_client:\n  route_sets:\n    - name: dup\n      type: cidr\n      asset: a\n      action: direct\n    - name: dup\n      type: cidr\n      asset: b\n      action: drop\n",
				wantErr: "duplicate name",
			},
			{
				name:    "missing route_set name",
				yaml:    "exit_client:\n  route_sets:\n    - type: cidr\n      asset: a\n      action: direct\n",
				wantErr: "name is required",
			},
			{
				name:    "invalid route_set type",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: domain\n      asset: a\n      action: direct\n",
				wantErr: "type",
			},
			{
				name:    "both path and asset",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      path: /tmp/a\n      asset: a\n      action: direct\n",
				wantErr: "exactly one of path or asset",
			},
			{
				name:    "neither path nor asset",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      action: direct\n",
				wantErr: "exactly one of path or asset",
			},
			{
				name:    "mmdb without countries",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: mmdb\n      asset: geo\n      action: direct\n",
				wantErr: "countries is required",
			},
			{
				name:    "cidr with countries",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      countries: [RU]\n      action: direct\n",
				wantErr: "countries is not allowed",
			},
			{
				name:    "invalid action",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: proxy\n",
				wantErr: "action",
			},
			{
				name:    "via with neither via nor exit_group",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: via\n",
				wantErr: "requires exactly one of via or exit_group",
			},
			{
				name:    "via with both via and exit_group",
				yaml:    "exit_client:\n  exit_groups:\n    eu: [10.42.0.10]\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: via\n      via: [10.42.0.10]\n      exit_group: eu\n",
				wantErr: "requires exactly one of via or exit_group",
			},
			{
				name:    "via with unknown exit_group",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: via\n      exit_group: missing\n",
				wantErr: "unknown exit_group",
			},
			{
				name:    "direct with via forbidden",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: direct\n      via: [10.42.0.10]\n",
				wantErr: "forbids via and exit_group",
			},
			{
				name:    "drop with exit_group forbidden",
				yaml:    "exit_client:\n  exit_groups:\n    eu: [10.42.0.10]\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: drop\n      exit_group: eu\n",
				wantErr: "forbids via and exit_group",
			},
			{
				name:    "negative watch_interval rejected",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: direct\n      watch_interval: -1s\n",
				wantErr: "watch_interval",
			},
			{
				name:    "bounds min > max rejected",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: direct\n      bounds:\n        min_prefixes: 50\n        max_prefixes: 10\n",
				wantErr: "min_prefixes",
			},
			{
				name:    "bounds min_v4_bits > 32 rejected",
				yaml:    "exit_client:\n  route_sets:\n    - name: r1\n      type: cidr\n      asset: list\n      action: direct\n      bounds:\n        min_v4_bits: 33\n",
				wantErr: "min_v4_bits",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := config.NewC(test.NewLogger())
				require.NoError(t, c.LoadString(tc.yaml))
				_, err := parseExitClientConfig(c)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			})
		}
	})

	t.Run("Configure rejects removing referenced exit_group but allows empty slice and clones snapshot", func(t *testing.T) {
		now := time.Unix(1700003100, 0)
		exitA := netip.MustParseAddr("10.42.0.10")
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				ExitGroups: map[string][]netip.Addr{
					"eu": {exitA},
				},
				RouteSets: []ExitRouteSetConfig{
					{
						Name:      "eu-routes",
						Type:      "cidr",
						Asset:     "eu-list",
						Action:    "via",
						ExitGroup: "eu",
					},
				},
			},
			Logger: test.NewLogger(),
			Now:    func() time.Time { return now },
		})
		require.NoError(t, err)

		// Attempting to remove "eu" while eu-routes references it fails atomically.
		emptyMap := map[string][]netip.Addr{}
		err = ec.Configure(ExitClientUpdate{ExitGroups: &emptyMap})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown exit_group")

		// Original state preserved.
		snap := ec.Snapshot(now)
		assert.Equal(t, []netip.Addr{exitA}, snap.ExitGroups["eu"])

		// Mutating snapshot does not mutate internal state.
		snap.ExitGroups["eu"][0] = netip.MustParseAddr("10.42.0.99")
		snap.RouteSets[0].Name = "mutated"
		snap2 := ec.Snapshot(now)
		assert.Equal(t, []netip.Addr{exitA}, snap2.ExitGroups["eu"])
		assert.Equal(t, "eu-routes", snap2.RouteSets[0].Name)

		// Updating "eu" to empty slice [] is allowed.
		emptySliceMap := map[string][]netip.Addr{"eu": {}}
		require.NoError(t, ec.Configure(ExitClientUpdate{ExitGroups: &emptySliceMap}))
		snap3 := ec.Snapshot(now)
		gotEu, exists := snap3.ExitGroups["eu"]
		require.True(t, exists)
		assert.Empty(t, gotEu)

		// Status includes RouteSets and ExitGroups.
		st := ec.Status(now)
		require.NotNil(t, st)
		require.Len(t, st.RouteSets, 1)
		assert.Contains(t, st.ExitGroups, "eu")
	})
}

func TestSyncHotApply_ExitGroupsWithoutMeshDNS(t *testing.T) {
	selfIP := netip.MustParseAddr("10.100.0.10")
	otherExit := netip.MustParseAddr("10.100.0.11")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "direct",
			ExitGroups: map[string][]netip.Addr{
				"eu": {otherExit},
			},
			RouteSets: []ExitRouteSetConfig{
				{
					Name:      "eu-set",
					Type:      "cidr",
					Asset:     "eu-cidrs",
					Action:    "via",
					ExitGroup: "eu",
				},
			},
		},
		IsSelf: func(ip netip.Addr) bool { return ip == selfIP },
		Logger: test.NewLogger(),
	})
	require.NoError(t, err)

	ifce := &Interface{exitClient: ec}
	hotApply := buildSyncHotApply(slog.New(slog.DiscardHandler), nil, ifce, nil)

	// Hot bundle with meshDNS == nil delivers ExitGroups (filtering selfIP and keeping empty group key)
	// and Exits atomically to exitClient.
	bundle := &controlplane.SignedConfigBundle{
		Rev: 2,
		Hot: controlplane.HotConfigPatch{
			Exits: []string{otherExit.String()},
			ExitGroups: map[string]controlplane.ExitGroup{
				"eu":        {Exits: []string{selfIP.String()}}, // empty after self-IP filter!
				"us":        {Exits: []string{otherExit.String()}},
				"self-only": {Exits: []string{selfIP.String()}},
			},
			DefaultExitGroup: "us",
		},
	}

	require.NoError(t, hotApply(context.Background(), bundle))

	snap := ec.Snapshot(time.Now())
	assert.Equal(t, []netip.Addr{otherExit}, snap.Exits)
	euAddrs, hasEU := snap.ExitGroups["eu"]
	require.True(t, hasEU)
	assert.Empty(t, euAddrs)
	assert.Equal(t, []netip.Addr{otherExit}, snap.ExitGroups["us"])
	assert.Contains(t, snap.ExitGroups, "self-only")
	assert.Empty(t, snap.ExitGroups["self-only"])
}

func TestSyncHotApply_ClearsRouteSetsAndDefaultAction(t *testing.T) {
	otherExit := netip.MustParseAddr("10.100.0.11")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultAction: "drop",
		},
		Logger: test.NewLogger(),
	})
	require.NoError(t, err)

	prCfgC := config.NewC(test.NewLogger())
	require.NoError(t, prCfgC.LoadString(`
proxy_router:
  enabled: true
  listeners:
    - listen: "127.0.0.1:4290"
      default_action: direct
`))
	prCfg, err := parseProxyRouterConfig(prCfgC, nil)
	require.NoError(t, err)
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config: prCfg,
		Logger: test.NewLogger(),
	})
	require.NoError(t, err)
	defer pr.Close()

	ifce := &Interface{exitClient: ec, proxyRouter: pr}
	hotApply := buildSyncHotApply(slog.New(slog.DiscardHandler), nil, ifce, nil)

	// Rev 1 applies DefaultAction, exit_client RouteSets, and proxy_router RouteSets.
	require.NoError(t, hotApply(context.Background(), &controlplane.SignedConfigBundle{
		Rev: 1,
		Hot: controlplane.HotConfigPatch{
			Exits:         []string{otherExit.String()},
			DefaultAction: "direct",
			RouteSets: []controlplane.RouteSetRef{
				{Name: "eu-set", Type: "cidr", Asset: "eu-cidrs", Action: "direct", Optional: true},
			},
			ProxyRouterRouteSets: []controlplane.RouteSetRef{
				{Name: "pr-set", Type: "cidr", Asset: "pr-cidrs", Optional: true},
			},
		},
	}))
	snap1 := ec.Snapshot(time.Now())
	assert.Equal(t, "direct", snap1.DefaultAction)
	assert.True(t, snap1.DefaultActionExplicit)
	require.Len(t, snap1.RouteSets, 1)
	require.Len(t, pr.policy.Load().routeSets, 1)

	// Rev 2 omits them (as happens over JSON omitempty when removed from topology) -> cleared!
	require.NoError(t, hotApply(context.Background(), &controlplane.SignedConfigBundle{
		Rev: 2,
		Hot: controlplane.HotConfigPatch{
			Exits: []string{otherExit.String()},
		},
	}))
	snap2 := ec.Snapshot(time.Now())
	assert.Equal(t, "drop", snap2.DefaultAction)
	assert.False(t, snap2.DefaultActionExplicit)
	assert.Empty(t, snap2.RouteSets)
	assert.Empty(t, pr.policy.Load().routeSets)

	// Explicit empty non-nil slices also clear on first application.
	hotApply2 := buildSyncHotApply(slog.New(slog.DiscardHandler), nil, ifce, nil)
	ec.Configure(ExitClientUpdate{
		RouteSets: &[]ExitRouteSetConfig{{Name: "local-set", Type: "cidr", Asset: "local-cidrs", Action: "direct", Optional: true}},
	})
	require.NoError(t, hotApply2(context.Background(), &controlplane.SignedConfigBundle{
		Rev: 3,
		Hot: controlplane.HotConfigPatch{
			RouteSets:            []controlplane.RouteSetRef{},
			ProxyRouterRouteSets: []controlplane.RouteSetRef{},
		},
	}))
	assert.Empty(t, ec.Snapshot(time.Now()).RouteSets)
	assert.Empty(t, pr.policy.Load().routeSets)
}

func TestExitClient_BlockedExitsAndManualExitConfig(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")
	now := time.Unix(1700008000, 0)

	t.Run("yaml parses and deduplicates blocked_exits and rejects invalid", func(t *testing.T) {
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString(`
exit_client:
  default_action: exit
  exits:
    - 10.42.0.10
    - 10.42.0.11
  blocked_exits:
    - 10.42.0.10
    - 10.42.0.12
    - 10.42.0.10
`))
		cfg, err := parseExitClientConfig(c)
		require.NoError(t, err)
		assert.Equal(t, []netip.Addr{exitA, exitC}, cfg.BlockedExits)

		bad := config.NewC(test.NewLogger())
		require.NoError(t, bad.LoadString("exit_client:\n  blocked_exits: [not-an-ip]\n"))
		_, err = parseExitClientConfig(bad)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exit_client.blocked_exits")
	})

	t.Run("ManualExit restore, clear, reload preservation, and reload blocking", func(t *testing.T) {
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString(`
exit_client:
  default_action: exit
  exits:
    - 10.42.0.10
    - 10.42.0.11
`))
		initial, err := parseExitClientConfig(c)
		require.NoError(t, err)

		ec, err := newExitClient(exitClientOptions{
			Config: initial,
			Logger: test.NewLogger(),
			Now:    func() time.Time { return now },
		})
		require.NoError(t, err)
		c.RegisterReloadCallback(ec.ReloadConfig)
		defer func() { require.NoError(t, ec.Close()) }()

		// Restore ManualExit to exitC (not yet in Exits) via Configure: adds to Exits, sets ActiveExit & ManualExit.
		require.NoError(t, ec.Configure(ExitClientUpdate{ManualExit: &exitC}))
		snap := ec.Snapshot(now)
		assert.Equal(t, exitC, snap.ActiveExit)
		assert.Equal(t, exitC.String(), snap.ManualExit)
		assert.Contains(t, snap.Exits, exitC)
		assert.Equal(t, "manual", snap.LastSwitchReason)

		// ReloadConfig preserves ManualExit when still in Exits and unblocked.
		res := c.ReloadConfigString(`
exit_client:
  default_action: exit
  exits:
    - 10.42.0.10
    - 10.42.0.11
    - 10.42.0.12
`)
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		snap = ec.Snapshot(now)
		assert.Equal(t, exitC, snap.ActiveExit)
		assert.Equal(t, exitC.String(), snap.ManualExit)

		// ReloadConfig with blocked_exits including exitC clears ManualExit and fails over cleanly with reason "blocked".
		res = c.ReloadConfigString(`
exit_client:
  default_action: exit
  exits:
    - 10.42.0.10
    - 10.42.0.11
    - 10.42.0.12
  blocked_exits:
    - 10.42.0.12
`)
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		snap = ec.Snapshot(now)
		assert.Equal(t, exitA, snap.ActiveExit)
		assert.Empty(t, snap.ManualExit)
		assert.Equal(t, "blocked", snap.LastSwitchReason)
		assert.Equal(t, []string{exitC.String()}, snap.ConfigBlockedExits)

		// Restoring a blocked ManualExit does not error and leaves ManualExit cleared.
		require.NoError(t, ec.Configure(ExitClientUpdate{ManualExit: &exitC}))
		snap = ec.Snapshot(now)
		assert.Equal(t, exitA, snap.ActiveExit)
		assert.Empty(t, snap.ManualExit)

		// SetManualExit sets exitB then clears it with zero addr.
		require.NoError(t, ec.SetManualExit(exitB))
		assert.Equal(t, exitB.String(), ec.Snapshot(now).ManualExit)
		require.NoError(t, ec.SetManualExit(netip.Addr{}))
		assert.Empty(t, ec.Snapshot(now).ManualExit)
		assert.Equal(t, exitB, ec.Snapshot(now).ActiveExit)
	})
}
