package controlplane

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func makeStage1ABaseTopology() *Topology {
	return &Topology{
		Version: SchemaVersion,
		Rev:     3,
		Network: NetworkConfig{
			Name:      "ha-mesh",
			CIDR:      "10.100.0.0/16",
			DNSDomain: "mesh",
		},
		ExitGroups: map[string]ExitGroup{
			"eu-exits": {Exits: []string{"gw-1", "gw-2"}},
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
			},
			{
				ID:    "gw-2",
				Name:  "gw-2",
				VPNIP: "10.100.0.3",
				Role:  "exit",
				Port:  intPtr(4243),
			},
			{
				ID:    "client-1",
				Name:  "client-1",
				VPNIP: "10.100.0.10",
				Role:  "desktop",
			},
		},
	}
}

func TestControlPlaneEndpointsAndReplicationSchema(t *testing.T) {
	pub1, _, err := GenerateSigningKeyPair()
	require.NoError(t, err)
	pub2, _, err := GenerateSigningKeyPair()
	require.NoError(t, err)
	k1 := EncodePublicKey(pub1)
	k2 := EncodePublicKey(pub2)

	cp := &ControlPlaneEndpoints{
		MeshURL:    "https://10.100.0.1:8443",
		MeshURLs:   []string{"https://10.100.0.1:8443", " https://10.100.0.4:8443 "},
		PublicKey:  k1,
		PublicKeys: []string{k1, k2},
		Replication: &ControlPlaneReplicationConfig{
			Peers: []string{"https://10.100.0.4:8443"},
		},
	}
	require.Equal(t, []string{"https://10.100.0.1:8443", "https://10.100.0.4:8443"}, cp.EffectiveMeshURLs())
	require.Equal(t, []string{k1, k2}, cp.EffectivePublicKeys())
	require.Equal(t, "primary", cp.Replication.EffectiveRole())

	topo := makeStage1ABaseTopology()
	topo.Network.ControlPlane = cp
	require.NoError(t, topo.Validate())

	topo.Network.ControlPlane.Replication.Role = "mirror"
	require.NoError(t, topo.Validate())

	topo.Network.ControlPlane.Replication.Role = "standby"
	require.ErrorContains(t, topo.Validate(), "replication.role")

	topoBadKey := makeStage1ABaseTopology()
	topoBadKey.Network.ControlPlane = &ControlPlaneEndpoints{
		PublicKeys: []string{"not-valid-base64-key"},
	}
	require.ErrorContains(t, topoBadKey.Validate(), "invalid Ed25519 public key")
}

func TestBinaryReleasesAndRouteSetTypesSchema(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	topo := makeStage1ABaseTopology()
	topo.Network.BinaryReleases = map[string]BinaryReleaseSpec{
		"stable": {
			Version: "1.13.0",
			SHA256ByPlatform: map[string]string{
				"darwin/arm64": sha,
				"linux/amd64":  sha,
			},
		},
	}
	topo.Profiles = map[string]NodeProfile{
		"mac": {
			Platform:      "darwin/arm64",
			BinaryChannel: "stable",
		},
	}
	topo.Nodes[3].Profile = "mac"
	topo.RouteSetSources = map[string]RouteSetSourceSpec{
		"ads-domains": {
			Type: "domain",
			URL:  "https://assets.example.com/ads.txt",
		},
		"mixed-rules": {
			Type: "mixed",
			URL:  "https://assets.example.com/mixed.txt",
		},
	}
	topo.DomainRoutes = []DomainRoute{
		{DomainSet: "ads-domains", Action: "direct", MatchSubdomains: true},
		{PatternsFile: "/etc/nebula/domains.txt", ExitGroup: "eu-exits"},
	}
	topo.Nodes[3].ExitClient = &ExitClientSpec{
		DefaultAction: "exit",
		Exits:         []string{"gw-1"},
		RouteSets: []RouteSetRef{
			{Name: "ads", Type: "domain", Asset: "ads-domains", Action: "direct"},
			{Name: "mix", Type: "mixed", Asset: "mixed-rules", Action: "via", ExitGroup: "eu-exits"},
		},
	}
	require.NoError(t, topo.Validate())

	// Reject unknown binary_channel.
	badChan := makeStage1ABaseTopology()
	badChan.Nodes[3].BinaryChannel = "nightly"
	require.ErrorContains(t, badChan.Validate(), "binary_channel")

	// Reject bad platform key in binary_releases.
	badPlat := makeStage1ABaseTopology()
	badPlat.Network.BinaryReleases = map[string]BinaryReleaseSpec{
		"stable": {
			Version:          "1.13.0",
			SHA256ByPlatform: map[string]string{"plan9/mips": sha},
		},
	}
	require.ErrorContains(t, badPlat.Validate(), "not a supported platform")

	// Reject domain_routes with both pattern and domain_set.
	badDR := makeStage1ABaseTopology()
	badDR.DomainRoutes = []DomainRoute{
		{Pattern: "example.com", DomainSet: "ads-domains", Action: "direct"},
	}
	require.ErrorContains(t, badDR.Validate(), "specify exactly one of pattern, domain_set, or patterns_file")
}

func TestRuntimePolicySchemaValidation(t *testing.T) {
	topo := makeStage1ABaseTopology()
	topo.Defaults.RuntimePolicy = &RuntimePolicy{
		PolicyRev:         1,
		DefaultAction:     "exit",
		Exits:             []string{"gw-1"},
		DNSServers:        []string{"1.1.1.1"},
		BypassCIDRs:       []string{"192.168.0.0/16"},
		AlwaysOnDefault:   boolPtr(true),
		KillswitchDefault: boolPtr(true),
		BlockIPv6Default:  boolPtr(true),
		ManageDNSDefault:  boolPtr(true),
		RoutingProfile:    "full",
		EnforcedFields:    []string{"killswitch_default"},
	}
	require.NoError(t, topo.Validate())

	bad := makeStage1ABaseTopology()
	bad.Nodes[3].RuntimePolicy = &RuntimePolicy{
		DefaultAction: "invalid-action",
	}
	require.ErrorContains(t, bad.Validate(), "default_action")

	badDNS := makeStage1ABaseTopology()
	badDNS.Nodes[3].RuntimePolicy = &RuntimePolicy{
		DNSServers: []string{"not-an-ip"},
	}
	require.ErrorContains(t, badDNS.Validate(), "dns_servers[0]")
}
