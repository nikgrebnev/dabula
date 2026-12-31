package nebula

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/routetable"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestVpnPanel_IdleDoesNotApplyOSOnChangeOrNetworkChange(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	drv := newMockVpnOSDriver()
	drv.onApply = make(chan vpnOSApplyRequest, 4)

	p, ec := newTestVpnPanel(t, drv)
	p.netChangeDebounce = 0
	p.gwPollInterval = 0
	p.Start()
	defer func() { require.NoError(t, p.Close()) }()

	p.mu.Lock()
	assert.False(t, p.osActive)
	assert.False(t, p.pendingNetReapply)
	p.mu.Unlock()

	// Trigger exit_client change + network change while panel is idle.
	ec.ReloadRouteSets()
	p.OnNetworkChange()

	// Also simulate gateway switch while idle.
	drv.setProbeGateway("192.168.1.1", "en1", true)
	assert.False(t, p.isOSProtectionActive())
	assert.False(t, p.pollPhysicalGateway())

	select {
	case req := <-drv.onApply:
		t.Fatalf("idle panel must not apply OS routes, got %+v", req)
	case <-time.After(100 * time.Millisecond):
	}
	drv.mu.Lock()
	assert.Empty(t, drv.applyCalls)
	drv.mu.Unlock()
}

func TestVpnPanel_ActiveOnChangeRefreshesOSWithoutLoop(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	drv := newMockVpnOSDriver()
	drv.onApply = make(chan vpnOSApplyRequest, 8)

	p, ec := newTestVpnPanel(t, drv)
	p.netChangeDebounce = 0
	p.gwPollInterval = 0
	p.Start()
	defer func() { require.NoError(t, p.Close()) }()

	// Activate VPN via API.
	p.mu.Lock()
	host := p.boundAddr
	p.mu.Unlock()
	req := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/vpn", strings.NewReader(`{"default_action":"exit","killswitch":true}`))
	req.Host = host
	req.Header.Set("X-Nebula-Token", p.csrfToken)
	req.Header.Set("Origin", "http://"+host)
	rec := httptest.NewRecorder()
	p.handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	select {
	case <-drv.onApply:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial Apply")
	}

	p.applyMu.Lock()
	genAfterInit := p.lastAppliedExitGen
	p.applyMu.Unlock()
	require.Greater(t, genAfterInit, uint64(0))

	// Redundant notification at the same Gen must NOT re-apply OS routes.
	p.onExitClientChange()
	select {
	case req := <-drv.onApply:
		t.Fatalf("unexpected re-apply at unchanged Gen %d: %+v", genAfterInit, req)
	case <-time.After(80 * time.Millisecond):
	}

	// ReloadRouteSets bumps ec.gen and fires SetOnChange -> coalesced Apply runs once.
	ec.ReloadRouteSets()
	select {
	case got := <-drv.onApply:
		assert.True(t, got.DefaultViaTunnel)
		assert.True(t, got.Killswitch)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnChange OS refresh after ReloadRouteSets")
	}

	p.applyMu.Lock()
	genAfterReload := p.lastAppliedExitGen
	p.applyMu.Unlock()
	assert.Greater(t, genAfterReload, genAfterInit)

	// No follow-up loop after refresh.
	select {
	case req := <-drv.onApply:
		t.Fatalf("unexpected loop re-apply after OnChange refresh: %+v", req)
	case <-time.After(80 * time.Millisecond):
	}
}

func TestVpnPanel_RollbackRestoresLastAppliedGenAndPendingNetReapply(t *testing.T) {
	drv := newMockVpnOSDriver()
	p, ec := newTestVpnPanel(t, drv)

	// Seed an active state with pendingNetReapply=true (simulated offline Always-On recovery).
	on := true
	_, err := p.ApplyUpdate(vpnPanelUpdateRequest{DefaultEnabled: &on, Killswitch: &on})
	require.NoError(t, err)

	p.applyMu.Lock()
	prevGen := p.lastAppliedExitGen
	p.applyMu.Unlock()
	require.Greater(t, prevGen, uint64(0))

	p.mu.Lock()
	p.pendingNetReapply = true
	p.mu.Unlock()

	// Next ApplyUpdate fails in OS driver -> must rollback ec and restore pendingNetReapply & lastAppliedExitGen.
	drv.mu.Lock()
	drv.applyErr = errors.New("boom")
	drv.mu.Unlock()

	_, err = p.ApplyUpdate(vpnPanelUpdateRequest{
		Exits: &[]string{"10.42.0.10"},
	})
	require.Error(t, err)

	p.mu.Lock()
	assert.True(t, p.pendingNetReapply, "failed ApplyUpdate must restore prevPendingNetReapply")
	p.mu.Unlock()

	p.applyMu.Lock()
	assert.Equal(t, ec.Snapshot(time.Now()).Gen, p.lastAppliedExitGen, "rollback must update lastAppliedExitGen to rolled-back gen")
	assert.Greater(t, p.lastAppliedExitGen, prevGen)
	p.applyMu.Unlock()

	// Failed split route update also restores prevPendingNetReapply and updates lastAppliedExitGen.
	genBeforeSplit := p.lastAppliedExitGen
	_, _, err = p.UpsertSplitRoute(ExitSplitRoute{
		CIDR: netip.MustParsePrefix("198.51.100.0/24"),
		Via:  netip.MustParseAddr("10.42.0.10"),
	})
	require.Error(t, err)

	p.mu.Lock()
	assert.True(t, p.pendingNetReapply, "failed split update must restore prevPendingNetReapply")
	p.mu.Unlock()

	p.applyMu.Lock()
	assert.Equal(t, ec.Snapshot(time.Now()).Gen, p.lastAppliedExitGen)
	assert.Greater(t, p.lastAppliedExitGen, genBeforeSplit)
	p.applyMu.Unlock()
}

func TestVpnPanel_AlwaysOnOfflineBootSetsOSActiveAndPendingNetReapply(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	stateDir := t.TempDir()
	require.NoError(t, saveVpnPanelDesiredState(stateDir, vpnPanelDesiredState{
		AlwaysOn:       true,
		DefaultEnabled: true,
		DefaultAction:  "exit",
		Exits:          []string{"10.42.0.10"},
		ActiveExit:     "10.42.0.10",
		Killswitch:     true,
	}))

	drv := newMockVpnOSDriver()
	drv.applyErr = errNoPhysicalGateway
	drv.setProbeGateway("", "", false)

	p, _ := newTestVpnPanel(t, drv)
	p.cfg.StateDir = stateDir
	p.netChangeDebounce = 0
	p.gwPollInterval = 0
	p.Start()
	defer func() { require.NoError(t, p.Close()) }()

	p.mu.Lock()
	assert.True(t, p.osActive, "offline Always-On boot must mark osActive=true")
	assert.True(t, p.pendingNetReapply, "offline Always-On boot must mark pendingNetReapply=true")
	p.mu.Unlock()
	assert.True(t, p.isOSProtectionActive())
}

func TestVpnPanel_DefaultActionDirectAndStateRouteSets(t *testing.T) {
	l := test.NewLogger()
	dir := t.TempDir()
	cidrPath := filepath.Join(dir, "direct.txt")
	require.NoError(t, os.WriteFile(cidrPath, []byte("198.51.100.0/24\n"), 0o600))

	reg := routetable.NewRegistry(l)
	defer reg.Close()

	exit1 := netip.MustParseAddr("10.42.0.10")
	makePanel := func(directMode string) (*vpnPanel, *mockVpnOSDriver) {
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultAction: "drop",
				DirectMode:    directMode,
				Exits:         []netip.Addr{exit1},
				RouteSets: []ExitRouteSetConfig{
					{Name: "loaded-direct", Type: "cidr", Path: cidrPath, Action: "direct"},
					{Name: "unloaded-block", Type: "cidr", Asset: "missing-asset", Action: "via", Via: []netip.Addr{exit1}},
				},
			},
			Logger:             l,
			RouteTableRegistry: reg,
			Probe: func(netip.Addr, time.Time) exitPeerHealth {
				return exitPeerHealth{Reachable: true, Direct: true, RTTMs: 12, HasTunnel: true}
			},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = ec.Close() })

		ctrl := &Control{
			f: &Interface{
				exitClient:    ec,
				myVpnAddrs:    []netip.Addr{netip.MustParseAddr("10.42.0.99")},
				myVpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")},
				l:             l,
			},
			l: l,
		}
		cfg := defaultVpnPanelConfig()
		cfg.Enabled = true
		cfg.Listen = "127.0.0.1:0"
		cfg.StateDir = t.TempDir()
		drv := newMockVpnOSDriver()
		p, err := newVpnPanelFromConfig(context.Background(), l, nil, ctrl, cfg, drv)
		require.NoError(t, err)
		return p, drv
	}

	// 1. Without direct_mode, default_action=direct returns 400 and keeps RouteSets intact.
	pNoDirect, _ := makePanel("")
	h1 := pNoDirect.handler()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4288/api/vpn", strings.NewReader(`{"default_action":"direct"}`))
	req.Host = "127.0.0.1:4288"
	req.Header.Set("X-Nebula-Token", pNoDirect.csrfToken)
	req.Header.Set("Origin", "http://127.0.0.1:4288")
	rec := httptest.NewRecorder()
	h1.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// /api/state exposes default_action, pending_sync, direct_suppressed, blocking_route_sets, route_sets.
	stateReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4288/api/state", nil)
	stateReq.Host = "127.0.0.1:4288"
	stateRec := httptest.NewRecorder()
	h1.ServeHTTP(stateRec, stateReq)
	require.Equal(t, http.StatusOK, stateRec.Code)

	var st vpnPanelState
	require.NoError(t, json.Unmarshal(stateRec.Body.Bytes(), &st))
	assert.Equal(t, "drop", st.ExitClient.DefaultAction)
	assert.True(t, st.ExitClient.PendingSync)
	assert.False(t, st.ExitClient.DirectSuppressed)
	assert.Equal(t, []string{"unloaded-block"}, st.ExitClient.BlockingRouteSets)
	require.Len(t, st.ExitClient.RouteSets, 2)
	assert.Equal(t, vpnPanelRouteSetSummary{Name: "loaded-direct", Type: "cidr", Action: "direct", Loaded: true}, st.ExitClient.RouteSets[0])
	assert.Equal(t, vpnPanelRouteSetSummary{Name: "unloaded-block", Type: "cidr", Action: "via", Loaded: false}, st.ExitClient.RouteSets[1])

	// 2. With direct_mode="userspace", default_action=direct succeeds (200) and activates DefaultViaTunnel.
	pDirect, drv2 := makePanel("userspace")
	h2 := pDirect.handler()
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4288/api/vpn", strings.NewReader(`{"default_action":"direct"}`))
	req2.Host = "127.0.0.1:4288"
	req2.Header.Set("X-Nebula-Token", pDirect.csrfToken)
	req2.Header.Set("Origin", "http://127.0.0.1:4288")
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, req2)
	require.Equal(t, http.StatusOK, rec2.Code)

	var st2 vpnPanelState
	require.NoError(t, json.Unmarshal(rec2.Body.Bytes(), &st2))
	assert.Equal(t, "direct", st2.ExitClient.DefaultAction)
	assert.False(t, st2.ExitClient.DefaultEnabled)
	assert.True(t, st2.ExitClient.PendingSync)
	assert.True(t, st2.ExitClient.DirectSuppressed)
	assert.Equal(t, []string{"unloaded-block"}, st2.ExitClient.BlockingRouteSets)
	require.Len(t, drv2.applyCalls, 1)
	assert.True(t, drv2.applyCalls[0].DefaultViaTunnel)
}

func TestVpnPanel_ExitExplainEndpoint(t *testing.T) {
	p, ec := newTestVpnPanel(t, newMockVpnOSDriver())
	on := true
	_, err := p.ApplyUpdate(vpnPanelUpdateRequest{DefaultEnabled: &on})
	require.NoError(t, err)
	require.NoError(t, ec.Configure(ExitClientUpdate{
		SplitRoutes: &[]ExitSplitRoute{
			{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Direct: true},
		},
	}))

	h := p.handler()
	doExplain := func(method, query string, withCSRF bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:4288/api/exit/explain"+query, nil)
		req.Host = "127.0.0.1:4288"
		if withCSRF {
			req.Header.Set("X-Nebula-Token", p.csrfToken)
			req.Header.Set("Origin", "http://127.0.0.1:4288")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Valid IPv4 -> 200
	rec := doExplain(http.MethodGet, "?ip=198.51.100.5", false)
	require.Equal(t, http.StatusOK, rec.Code)
	var res ExitRouteExplainResult
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	assert.Equal(t, "layer3:static_split", res.Layer)
	assert.Equal(t, "direct", res.Decision)

	// Valid IPv6 -> 200
	rec = doExplain(http.MethodGet, "?ip=2001:db8::1", false)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	assert.Equal(t, netip.MustParseAddr("2001:db8::1"), res.IP)

	// Self VPN IP -> layer1:self
	rec = doExplain(http.MethodGet, "?ip=10.42.0.99", false)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	assert.Equal(t, "layer1:self", res.Layer)
	assert.Equal(t, "direct", res.Decision)

	// Validation errors: missing, invalid hostname, zone ID -> 400
	assert.Equal(t, http.StatusBadRequest, doExplain(http.MethodGet, "", false).Code)
	assert.Equal(t, http.StatusBadRequest, doExplain(http.MethodGet, "?ip=example.com", false).Code)
	assert.Equal(t, http.StatusBadRequest, doExplain(http.MethodGet, "?ip=fe80::1%25en0", false).Code)

	// HEAD validates params (400 on bad IP, 200 with empty body on good IP)
	assert.Equal(t, http.StatusBadRequest, doExplain(http.MethodHead, "?ip=bad", false).Code)
	headOK := doExplain(http.MethodHead, "?ip=1.1.1.1", false)
	assert.Equal(t, http.StatusOK, headOK.Code)
	assert.Empty(t, headOK.Body.String())

	// POST -> 405 with valid CSRF token
	postRec := doExplain(http.MethodPost, "?ip=1.1.1.1", true)
	assert.Equal(t, http.StatusMethodNotAllowed, postRec.Code)
	assert.Equal(t, "GET, HEAD", postRec.Header().Get("Allow"))

	// Nil ctrl -> 503 (exitClient unavailable), no panic
	cfg := defaultVpnPanelConfig()
	cfg.Enabled = true
	cfg.Listen = "127.0.0.1:0"
	cfg.StateDir = t.TempDir()
	pNilCtrl, err := newVpnPanelFromConfig(context.Background(), test.NewLogger(), nil, nil, cfg, newMockVpnOSDriver())
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4288/api/exit/explain?ip=1.1.1.1", nil)
	req.Host = "127.0.0.1:4288"
	rec503 := httptest.NewRecorder()
	pNilCtrl.handler().ServeHTTP(rec503, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec503.Code)
}

func TestVpnPanel_LoadAndPersistDesiredStateDefaultAction(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(`{"alwaysOn":true,"default_action":"direct","exits":["10.42.0.10"],"killswitch":true}`)
	require.NoError(t, os.WriteFile(vpnPanelDesiredPath(dir), raw, 0o600))

	ds, ok, err := loadVpnPanelDesiredState(dir)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "direct", ds.DefaultAction)
	assert.False(t, ds.DefaultEnabled)
	assert.True(t, isActiveAlwaysOnDesired(ds))
}
