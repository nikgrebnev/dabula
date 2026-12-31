package nebula

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/controlplane"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMeshDNS_EmptyExitGroupsVsHostsRejection(t *testing.T) {
	t.Parallel()

	// 1. Exit groups accept empty list
	l := config.NewC(nil)
	l.Settings = map[string]any{
		"mesh_dns": map[string]any{
			"enabled": true,
			"exit_groups": map[string]any{
				"eu": []string{},
			},
		},
	}
	exitGroups, err := parseMeshDNSExitGroups(l)
	require.NoError(t, err)
	require.Contains(t, exitGroups, "eu")
	require.Empty(t, exitGroups["eu"])

	// 2. Hosts reject empty list
	l2 := config.NewC(nil)
	l2.Settings = map[string]any{
		"mesh_dns": map[string]any{
			"enabled": true,
			"hosts": map[string]any{
				"foo.example.com": []string{},
			},
		},
	}
	_, err = parseMeshDNSHosts(l2)
	require.Error(t, err)

	// 3. Real NewMeshDNS + ReloadConfig with exit_groups: { eu: [] } and domain_routes referencing eu
	//    succeeds, fails closed with SERVFAIL at query time, and hosts: { foo: [] } still fails.
	var upstreamCalls atomic.Int32
	m, err := NewMeshDNS(MeshDNSConfig{
		Domain: "mesh",
		ExitGroups: map[string][]netip.Addr{
			"eu": {},
		},
		DomainRoutes: []MeshDomainRoute{
			{Pattern: "*.example.org", ExitGroup: "eu"},
		},
	}, MeshDNSOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		UpstreamExchange: func(_ context.Context, _ *dns.Msg, _ netip.Addr, _ []string) (*dns.Msg, error) {
			upstreamCalls.Add(1)
			return nil, nil
		},
	})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("sub.example.org.", dns.TypeA)
	resp := m.HandleQuery(context.Background(), q)
	require.NotNil(t, resp)
	assert.Equal(t, dns.RcodeServerFailure, resp.Rcode)
	assert.Equal(t, int32(0), upstreamCalls.Load(), "empty exit_group must fail closed without calling upstream")

	// ReloadConfig with empty exit_group + domain_route succeeds; UpdateExitGroups preserves empty key.
	require.NoError(t, m.ReloadConfig(MeshDNSConfig{
		Domain: "mesh",
		ExitGroups: map[string][]netip.Addr{
			"eu": {},
		},
		DomainRoutes: []MeshDomainRoute{
			{Pattern: "app.example.org", ExitGroup: "eu"},
		},
	}))
	m.UpdateExitGroups(map[string][]netip.Addr{"eu": {}})
	require.NoError(t, m.UpdateDomainRoutes([]MeshDomainRoute{{Pattern: "app.example.org", ExitGroup: "eu"}}))

	// hosts: { foo: [] } still fails on NewMeshDNS and ReloadConfig.
	_, err = NewMeshDNS(MeshDNSConfig{
		Domain: "mesh",
		Hosts:  map[string][]netip.Addr{"foo": {}},
	}, MeshDNSOptions{})
	require.Error(t, err)

	err = m.ReloadConfig(MeshDNSConfig{
		Domain: "mesh",
		Hosts:  map[string][]netip.Addr{"foo": {}},
	})
	require.Error(t, err)

	// Hot-apply via buildSyncHotApply preserves empty exit_groups for MeshDNS so domain_routes succeed and fail closed.
	hotApply := buildSyncHotApply(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, m)
	err = hotApply(context.Background(), &controlplane.SignedConfigBundle{
		Rev: 2,
		Hot: controlplane.HotConfigPatch{
			ExitGroups: map[string]controlplane.ExitGroup{
				"eu": {Exits: []string{}},
			},
			DomainRoutes: []controlplane.DomainRoute{
				{Pattern: "*.example.org", ExitGroup: "eu"},
			},
		},
	})
	require.NoError(t, err)
	resp2 := m.HandleQuery(context.Background(), q)
	require.NotNil(t, resp2)
	assert.Equal(t, dns.RcodeServerFailure, resp2.Rcode)
	assert.Equal(t, int32(0), upstreamCalls.Load())
}

func TestPhoneProfile_DirectModeUserspace(t *testing.T) {
	t.Parallel()

	_, _ = RenderPhoneProfileConfigYAML(&PhoneProfile{}, PhoneConfigOptions{})

	c := config.NewC(nil)
	require.NoError(t, c.LoadString(`
exit_client:
  enabled: true
  direct_mode: userspace
`))

	ecCfg, err := parseExitClientConfig(c)
	require.NoError(t, err)
	require.Equal(t, "userspace", ecCfg.DirectMode)
}
