package controlplane

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func makeMinimalRouteSetTopology() *Topology {
	return &Topology{
		Version: SchemaVersion,
		Rev:     1,
		Network: NetworkConfig{
			Name:      "test-net",
			CIDR:      "10.100.0.0/16",
			DNSDomain: "mesh",
		},
		ExitGroups: map[string]ExitGroup{
			"sole-exit": {Exits: []string{"gw-1"}},
		},
		RouteSetSources: map[string]RouteSetSourceSpec{
			"ru-cidrs": {
				Type:   "cidr",
				URL:    "https://assets.example.com/ru.txt",
				Format: "raw",
			},
			"geoip-country": {
				Type:    "mmdb",
				URLEnv:  "GEOIP_URL",
				AuthEnv: "GEOIP_AUTH",
				Format:  "tar.gz",
			},
		},
		ProxyRouters: map[string]ProxyRouterProfile{
			"pr-1": {
				RouteSets: []RouteSetRef{
					{
						Name:      "geo-ru",
						Type:      "mmdb",
						Asset:     "geoip-country",
						Countries: []string{"RU"},
					},
				},
				Listeners: []ProxyListenerSpec{
					{
						Listen:        "127.0.0.1:1080",
						DefaultAction: "deny",
						Rules: []ProxyDomainRule{
							{
								Action:          "direct",
								CIDRs:           []string{"192.0.2.0/24"},
								RouteSets:       []string{"geo-ru"},
								MatchResolvedIP: true,
							},
						},
					},
				},
			},
		},
		Nodes: []NodeSpec{
			{
				ID:              "lh-1",
				Name:            "lh-1",
				VPNIP:           "10.100.0.1",
				Role:            "lighthouse",
				AmLighthouse:    boolPtr(true),
				Port:            intPtr(4242),
				PublicEndpoints: []string{"203.0.113.1:4242"},
			},
			{
				ID:    "gw-1",
				Name:  "gw-1",
				VPNIP: "10.100.0.2",
				Role:  "exit",
				Port:  intPtr(4243),
				MeshDNS: &MeshDNSSpec{
					Enabled: boolPtr(true),
					Listen:  "127.0.0.1:5353",
				},
				ExitClient: &ExitClientSpec{
					DefaultAction: "direct",
					DirectMode:    "userspace",
					RouteSets: []RouteSetRef{
						{
							Name:     "ru-direct",
							Type:     "cidr",
							Asset:    "ru-cidrs",
							Action:   "direct",
							Optional: true,
						},
					},
				},
			},
			{
				ID:          "client-1",
				Name:        "client-1",
				VPNIP:       "10.100.0.3",
				Role:        "desktop",
				ProxyRouter: "pr-1",
				ExitClient: &ExitClientSpec{
					DefaultAction: "exit",
					DirectMode:    "os",
					Exits:         []string{"gw-1"},
					RouteSets: []RouteSetRef{
						{
							Name:      "ru-via",
							Type:      "cidr",
							Asset:     "ru-cidrs",
							Action:    "via",
							ExitGroup: "sole-exit",
						},
					},
				},
			},
		},
	}
}

func TestRouteSetSchemaValidation(t *testing.T) {
	t.Run("rejects raw secrets in route_set_sources url", func(t *testing.T) {
		badURLs := []struct {
			name string
			url  string
		}{
			{name: "userinfo", url: "https://user:secret@example.com/db.mmdb"},
			{name: "license_key", url: "https://example.com/db.mmdb?license_key=abc123"},
			{name: "token", url: "https://example.com/list.txt?token=xyz"},
			{name: "key", url: "https://example.com/list.txt?Key=xyz"},
			{name: "password", url: "https://example.com/list.txt?password=pw"},
			{name: "secret", url: "https://example.com/list.txt?secret=s"},
		}
		for _, tc := range badURLs {
			t.Run(tc.name, func(t *testing.T) {
				topo := makeMinimalRouteSetTopology()
				topo.RouteSetSources["bad"] = RouteSetSourceSpec{
					Type: "cidr",
					URL:  tc.url,
				}
				err := topo.Validate()
				require.Errorf(t, err, "expected validation error for url %s", tc.url)
			})
		}
	})

	t.Run("rejects missing or mismatched asset source", func(t *testing.T) {
		topo := makeMinimalRouteSetTopology()
		topo.Nodes[2].ExitClient.RouteSets[0].Asset = "missing-asset"
		err := topo.Validate()
		require.Error(t, err)
		require.ErrorContains(t, err, "missing-asset")

		topo2 := makeMinimalRouteSetTopology()
		pr := topo2.ProxyRouters["pr-1"]
		pr.RouteSets[0].Asset = "missing-pr-asset"
		topo2.ProxyRouters["pr-1"] = pr
		err = topo2.Validate()
		require.Error(t, err)
		require.ErrorContains(t, err, "missing-pr-asset")

		topo3 := makeMinimalRouteSetTopology()
		topo3.Nodes[2].ExitClient.RouteSets[0].Asset = "geoip-country" // mmdb vs cidr
		err = topo3.Validate()
		require.Error(t, err)
	})

	t.Run("keeps >= 1 exit validation in raw exit_groups", func(t *testing.T) {
		topo := makeMinimalRouteSetTopology()
		topo.ExitGroups["empty"] = ExitGroup{Exits: nil}
		err := topo.Validate()
		require.Error(t, err)
		require.ErrorContains(t, err, "exit_groups.empty.exits")
	})

	t.Run("rejects invalid route_set_sources name and dual via/exit_group", func(t *testing.T) {
		topo := makeMinimalRouteSetTopology()
		topo.RouteSetSources["../BadName"] = RouteSetSourceSpec{
			Type: "cidr",
			URL:  "https://assets.example.com/bad.txt",
		}
		err := topo.Validate()
		require.Error(t, err)
		require.ErrorContains(t, err, "invalid route_set_sources name")

		topo2 := makeMinimalRouteSetTopology()
		topo2.Nodes[2].ExitClient.RouteSets[0].Via = []string{"gw-1"}
		err = topo2.Validate()
		require.Error(t, err)
		require.ErrorContains(t, err, "requires exactly one of via or exit_group")
	})

	t.Run("ProxyDomainRule omits domains for IP-only rules", func(t *testing.T) {
		rule := ProxyDomainRule{
			Action:          "direct",
			CIDRs:           []string{"192.0.2.0/24"},
			RouteSets:       []string{"geo-ru"},
			MatchResolvedIP: true,
		}
		yamlBytes, err := yaml.Marshal(rule)
		require.NoError(t, err)
		require.NotContains(t, string(yamlBytes), "domains")

		jsonBytes, err := json.Marshal(rule)
		require.NoError(t, err)
		require.NotContains(t, string(jsonBytes), `"domains"`)
	})
}

func TestRouteSetCompilerAndDiff(t *testing.T) {
	t.Run("sole-member exit_groups filtered by selfIPStr emits non-nil empty [] not null", func(t *testing.T) {
		topo := makeMinimalRouteSetTopology()
		require.NoError(t, topo.Validate())

		cn, err := CompileNode(topo, "gw-1", CompileOptions{})
		require.NoError(t, err)

		var doc map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(cn.NebulaYAML), &doc))

		md, ok := doc["mesh_dns"].(map[string]any)
		require.True(t, ok)
		mdGroups, ok := md["exit_groups"].(map[string]any)
		require.True(t, ok)
		mdSole, exists := mdGroups["sole-exit"]
		require.True(t, exists, "mesh_dns.exit_groups.sole-exit must not be deleted")
		require.IsType(t, []any{}, mdSole)
		require.Empty(t, mdSole)

		ec, ok := doc["exit_client"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "direct", ec["default_action"])
		require.Equal(t, "userspace", ec["direct_mode"])
		ecGroups, ok := ec["exit_groups"].(map[string]any)
		require.True(t, ok)
		ecSole, exists := ecGroups["sole-exit"]
		require.True(t, exists, "exit_client.exit_groups.sole-exit must not be deleted")
		require.IsType(t, []any{}, ecSole)
		require.Empty(t, ecSole)

		require.NotContains(t, cn.NebulaYAML, "sole-exit: null")

		require.NotNil(t, cn.Bundle.Hot.ExitGroups["sole-exit"].Exits)
		require.Empty(t, cn.Bundle.Hot.ExitGroups["sole-exit"].Exits)
		hotJSON, err := json.Marshal(cn.Bundle.Hot)
		require.NoError(t, err)
		require.Contains(t, string(hotJSON), `"exits":[]`)
		require.NotContains(t, string(hotJSON), `"exits":null`)
	})

	t.Run("compiled proxy_router and HotConfigPatch carry route_sets and omit empty domains", func(t *testing.T) {
		topo := makeMinimalRouteSetTopology()
		require.NoError(t, topo.Validate())

		cn, err := CompileNode(topo, "client-1", CompileOptions{})
		require.NoError(t, err)

		var doc map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(cn.NebulaYAML), &doc))

		pr, ok := doc["proxy_router"].(map[string]any)
		require.True(t, ok)
		require.Contains(t, pr, "route_sets")
		listeners := pr["listeners"].([]any)
		rule := listeners[0].(map[string]any)["rules"].([]any)[0].(map[string]any)
		_, hasDomains := rule["domains"]
		require.False(t, hasDomains, "IP/GeoIP rule must not emit domains")
		require.Equal(t, []any{"192.0.2.0/24"}, rule["cidrs"])
		require.Equal(t, []any{"geo-ru"}, rule["route_sets"])
		require.Equal(t, true, rule["match_resolved_ip"])

		require.Equal(t, "exit", cn.Bundle.Hot.DefaultAction)
		require.Len(t, cn.Bundle.Hot.RouteSets, 1)
		require.Equal(t, "ru-via", cn.Bundle.Hot.RouteSets[0].Name)
		require.Len(t, cn.Bundle.Hot.ProxyRouterRouteSets, 1)
		require.Equal(t, "geo-ru", cn.Bundle.Hot.ProxyRouterRouteSets[0].Name)
	})

	t.Run("DiffTopologies populates ChangedRouteSetSources", func(t *testing.T) {
		oldTopo := makeMinimalRouteSetTopology()
		newTopo := makeMinimalRouteSetTopology()
		newTopo.Rev = 2
		src := newTopo.RouteSetSources["ru-cidrs"]
		src.RefreshInterval = "12h"
		newTopo.RouteSetSources["ru-cidrs"] = src
		newTopo.RouteSetSources["extra-cidrs"] = RouteSetSourceSpec{
			Type: "cidr",
			URL:  "https://assets.example.com/extra.txt",
		}

		diff, err := DiffTopologies(oldTopo, newTopo, CompileOptions{})
		require.NoError(t, err)
		require.Equal(t, []string{"extra-cidrs", "ru-cidrs"}, diff.ChangedRouteSetSources)

		initDiff, err := DiffTopologies(nil, newTopo, CompileOptions{})
		require.NoError(t, err)
		require.Equal(t, []string{"extra-cidrs", "geoip-country", "ru-cidrs"}, initDiff.ChangedRouteSetSources)
	})

	t.Run("extractStructuralYAML strips hot route_sets fields and keeps direct_mode structural", func(t *testing.T) {
		baseYAML := `
exit_client:
  direct_mode: userspace
  default_action: exit
  exit_groups:
    sole: []
  route_sets:
    - name: ru
      type: cidr
      asset: ru-cidrs
      action: direct
proxy_router:
  enabled: true
  route_sets:
    - name: geo-ru
      type: mmdb
      asset: geoip-country
      countries:
        - RU
  listeners:
    - listen: 127.0.0.1:1080
      default_action: deny
`
		st, err := extractStructuralYAML(baseYAML)
		require.NoError(t, err)

		ec, ok := st["exit_client"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "userspace", ec["direct_mode"])
		require.NotContains(t, ec, "exit_groups")
		require.NotContains(t, ec, "route_sets")
		require.NotContains(t, ec, "default_action")

		pr, ok := st["proxy_router"].(map[string]any)
		require.True(t, ok)
		require.NotContains(t, pr, "route_sets")
		require.Contains(t, pr, "listeners")

		hotChanged := strings.Replace(baseYAML, "default_action: exit", "default_action: direct", 1)
		stHot, err := extractStructuralYAML(hotChanged)
		require.NoError(t, err)
		require.True(t, yamlEqual(st, stHot))

		structChanged := strings.Replace(baseYAML, "direct_mode: userspace", "direct_mode: os", 1)
		stStruct, err := extractStructuralYAML(structChanged)
		require.NoError(t, err)
		require.False(t, yamlEqual(st, stStruct))
	})
}
