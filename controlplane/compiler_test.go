package controlplane

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestCompilerStage1AChannels(t *testing.T) {
	shaMac := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaLin := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	topo := makeStage1ABaseTopology()
	topo.Rev = 12
	topo.Network.BinaryReleases = map[string]BinaryReleaseSpec{
		"stable": {
			Version: "1.14.0",
			SHA256ByPlatform: map[string]string{
				"linux/amd64":  shaLin,
				"darwin/arm64": shaMac,
			},
			AllowDowngrade: false,
		},
		"canary": {
			Version: "1.15.0-rc1",
			SHA256ByPlatform: map[string]string{
				"darwin/arm64": shaMac,
			},
			AllowDowngrade: true,
		},
	}
	topo.Defaults.BinaryChannel = "stable"
	topo.Defaults.RuntimePolicy = &RuntimePolicy{
		PolicyRev:         4,
		DefaultAction:     "direct",
		Exits:             []string{"gw-1"},
		BlockedExits:      []string{"gw-2"},
		DNSServers:        []string{"1.1.1.1"},
		BypassCIDRs:       []string{"10.0.0.0/8"},
		AlwaysOnDefault:   boolPtr(true),
		KillswitchDefault: boolPtr(false),
		BlockIPv6Default:  boolPtr(true),
		ManageDNSDefault:  boolPtr(true),
		RoutingProfile:    "split",
		EnforcedFields:    []string{"block_ipv6_default"},
	}
	topo.Profiles = map[string]NodeProfile{
		"mac-canary": {
			Platform:      "darwin/arm64",
			BinaryChannel: "canary",
			RuntimePolicy: &RuntimePolicy{
				DefaultAction:     "exit",
				KillswitchDefault: boolPtr(true),
				RoutingProfile:    "full",
			},
		},
	}
	topo.DomainRoutes = []DomainRoute{
		{DomainSet: "ru-domains", Action: "direct", MatchSubdomains: true},
		{PatternsFile: "/var/lib/nebula/vpn-domains.txt", ExitGroup: "eu-exits"},
	}
	topo.Nodes[3].Profile = "mac-canary"
	topo.Nodes[3].MeshDNS = &MeshDNSSpec{
		Enabled: boolPtr(true),
		Listen:  "127.0.0.1:5353",
	}
	topo.Nodes[3].RuntimePolicy = &RuntimePolicy{
		PolicyRev:      9,
		Exits:          []string{"gw-2", "gw-1"},
		BlockedExits:   []string{"gw-1"},
		EnforcedFields: []string{"always_on_default", "killswitch_default"},
		ForceApply:     true,
	}

	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	cn, err := CompileNode(topo, "client-1", CompileOptions{SigningKey: priv})
	require.NoError(t, err)
	require.NoError(t, cn.Bundle.VerifyForNode(pub, "ha-mesh", "client-1", 11))

	// Channel 1: BinaryTarget populated from canary + darwin/arm64.
	require.NotNil(t, cn.Bundle.BinaryTarget)
	require.Equal(t, "1.15.0-rc1", cn.Bundle.BinaryTarget.Version)
	require.Equal(t, shaMac, cn.Bundle.BinaryTarget.SHA256)
	require.Equal(t, "/api/cp/sync/bin/darwin/arm64", cn.Bundle.BinaryTarget.URL)
	require.True(t, cn.Bundle.BinaryTarget.AllowDowngrade)

	// Channel 2: DomainRoutes in HotConfigPatch and compiled YAML.
	require.Len(t, cn.Bundle.Hot.DomainRoutes, 2)
	require.Equal(t, "ru-domains", cn.Bundle.Hot.DomainRoutes[0].DomainSet)
	require.True(t, cn.Bundle.Hot.DomainRoutes[0].MatchSubdomains)
	require.Equal(t, "/var/lib/nebula/vpn-domains.txt", cn.Bundle.Hot.DomainRoutes[1].PatternsFile)

	var doc map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(cn.NebulaYAML), &doc))
	md := doc["mesh_dns"].(map[string]any)
	drs := md["domain_routes"].([]any)
	require.Len(t, drs, 2)
	dr0 := drs[0].(map[string]any)
	require.Equal(t, "ru-domains", dr0["domain_set"])
	require.Equal(t, true, dr0["match_subdomains"])
	_, hasPattern := dr0["pattern"]
	require.False(t, hasPattern)
	dr1 := drs[1].(map[string]any)
	require.Equal(t, "/var/lib/nebula/vpn-domains.txt", dr1["patterns_file"])

	// Channel 3: Merged RuntimePolicy (defaults -> profile -> node) with resolved exit IPs.
	rp := cn.Bundle.RuntimePolicy
	require.NotNil(t, rp)
	require.Equal(t, uint64(9), rp.PolicyRev)
	require.Equal(t, "exit", rp.DefaultAction)
	require.Equal(t, []string{"10.100.0.3", "10.100.0.2"}, rp.Exits)
	require.Equal(t, []string{"10.100.0.3", "10.100.0.2"}, rp.BlockedExits)
	require.Equal(t, []string{"1.1.1.1"}, rp.DNSServers)
	require.Equal(t, []string{"10.0.0.0/8"}, rp.BypassCIDRs)
	require.NotNil(t, rp.AlwaysOnDefault)
	require.True(t, *rp.AlwaysOnDefault)
	require.NotNil(t, rp.KillswitchDefault)
	require.True(t, *rp.KillswitchDefault)
	require.NotNil(t, rp.BlockIPv6Default)
	require.True(t, *rp.BlockIPv6Default)
	require.NotNil(t, rp.ManageDNSDefault)
	require.True(t, *rp.ManageDNSDefault)
	require.Equal(t, "full", rp.RoutingProfile)
	require.Equal(t, []string{"always_on_default", "killswitch_default"}, rp.EnforcedFields)
	require.True(t, rp.ForceApply)

	// Node without binary platform omits BinaryTarget cleanly.
	lh, err := CompileNode(topo, "lh-1", CompileOptions{})
	require.NoError(t, err)
	require.Nil(t, lh.Bundle.BinaryTarget)
}
