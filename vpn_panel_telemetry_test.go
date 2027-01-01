package nebula

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVpnPanel_LogsAPI(t *testing.T) {
	l := logging.NewLogger(io.Discard)
	driver := newMockVpnOSDriver()
	cfg := defaultVpnPanelConfig()
	cfg.Enabled = true
	cfg.Listen = "127.0.0.1:0"
	cfg.StateDir = t.TempDir()

	p, err := newVpnPanelFromConfig(context.Background(), l, nil, nil, cfg, driver)
	require.NoError(t, err)

	sub := l.With("component", "routing")
	l.Info("boot complete", "version", "test")
	sub.Warn("exit degraded", "peer", "10.42.0.10")
	sub.Error("dial failed", "code", 502)

	h := p.handler()

	// GET /api/logs default params
	req := httptest.NewRequest(http.MethodGet, "/api/logs", nil)
	req.Host = "127.0.0.1:4288"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp vpnPanelLogsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, uint64(3), resp.LastSeq)
	require.Len(t, resp.Entries, 3)
	assert.Equal(t, "boot complete", resp.Entries[0].Message)
	assert.Equal(t, "routing", resp.Entries[1].Attrs["component"])
	assert.Equal(t, "error", resp.Entries[2].Level)

	// HEAD /api/logs
	headReq := httptest.NewRequest(http.MethodHead, "/api/logs?level=warn&limit=10", nil)
	headReq.Host = "127.0.0.1:4288"
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, headReq)
	assert.Equal(t, http.StatusOK, headRec.Code)
	assert.Empty(t, headRec.Body.Bytes())

	// Query filters: since + level + limit clamp (>512)
	filterReq := httptest.NewRequest(http.MethodGet, "/api/logs?since=1&level=warn&limit=9999", nil)
	filterReq.Host = "127.0.0.1:4288"
	filterRec := httptest.NewRecorder()
	h.ServeHTTP(filterRec, filterReq)
	require.Equal(t, http.StatusOK, filterRec.Code)
	var filtered vpnPanelLogsResponse
	require.NoError(t, json.Unmarshal(filterRec.Body.Bytes(), &filtered))
	assert.Equal(t, uint64(3), filtered.LastSeq)
	require.Len(t, filtered.Entries, 2)
	assert.Equal(t, "warn", filtered.Entries[0].Level)
	assert.Equal(t, "error", filtered.Entries[1].Level)

	// Invalid params -> 400
	for _, rawURL := range []string{"/api/logs?since=abc", "/api/logs?limit=0", "/api/logs?level=bogus"} {
		badReq := httptest.NewRequest(http.MethodGet, rawURL, nil)
		badReq.Host = "127.0.0.1:4288"
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badReq)
		assert.Equal(t, http.StatusBadRequest, badRec.Code, rawURL)
	}

	// Non-GET/HEAD -> 405 (with valid CSRF)
	postReq := httptest.NewRequest(http.MethodPost, "/api/logs", nil)
	postReq.Host = "127.0.0.1:4288"
	postReq.Header.Set("X-Nebula-Token", p.csrfToken)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	assert.Equal(t, http.StatusMethodNotAllowed, postRec.Code)
}

func TestVpnPanel_StatsAndTelemetry(t *testing.T) {
	l := logging.NewLogger(io.Discard)
	var nowUnix atomic.Int64
	nowUnix.Store(1700000000)

	dir := t.TempDir()
	directFile := filepath.Join(dir, "direct.cidr")
	viaFile := filepath.Join(dir, "via.cidr")
	require.NoError(t, os.WriteFile(directFile, []byte("198.51.100.0/24\n"), 0o600))
	require.NoError(t, os.WriteFile(viaFile, []byte("203.0.113.0/24\n"), 0o600))

	exitA := netip.MustParseAddr("10.42.0.10")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			DefaultAction:  "exit",
			Exits:          []netip.Addr{exitA},
			RouteSets: []ExitRouteSetConfig{
				{Name: "local_direct", Type: "cidr", Path: directFile, Action: "direct"},
				{Name: "corp_via", Type: "cidr", Path: viaFile, Action: "via", Via: []netip.Addr{exitA}},
			},
		},
		Logger: l,
		Now:    func() time.Time { return time.Unix(nowUnix.Load(), 0) },
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			return exitPeerHealth{Reachable: true, Direct: true, RTTMs: 12, HasTunnel: true}
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ec.Close() })

	// Verify route_set hit counters + 2s deduplication for recentDecisions.
	pktDirect := &firewall.Packet{RemoteAddr: netip.MustParseAddr("198.51.100.42"), Protocol: iputil.IPProtocolTCP, LocalPort: 50000, RemotePort: 443}
	pktVia := &firewall.Packet{RemoteAddr: netip.MustParseAddr("203.0.113.7"), Protocol: iputil.IPProtocolTCP, LocalPort: 50001, RemotePort: 443}
	pktDefault := &firewall.Packet{RemoteAddr: netip.MustParseAddr("192.0.2.55"), Protocol: iputil.IPProtocolTCP, LocalPort: 50002, RemotePort: 443}

	dec, _ := ec.RouteExplicitWithLen(pktDirect, 120)
	assert.Equal(t, exitRouteDirect, dec)
	// Same dst within 2s: stats MUST increment, recentDecisions MUST dedupe.
	dec, _ = ec.RouteExplicitWithLen(pktDirect, 280)
	assert.Equal(t, exitRouteDirect, dec)

	dec, via := ec.RouteExplicitWithLen(pktVia, 500)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitA, via)

	dec, via = ec.RouteDefault(pktDefault)
	assert.Equal(t, exitRoutePeer, dec)
	assert.Equal(t, exitA, via)

	// Advance clock by 2 seconds -> same dstIP records a fresh recentDecision.
	nowUnix.Add(2)
	dec, _ = ec.RouteExplicitWithLen(pktDirect, 100)
	assert.Equal(t, exitRouteDirect, dec)

	// Verify cap 64 ring wrap + concurrent race safety.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				dst := netip.AddrFrom4([4]byte{198, 51, 100, byte(100 + id*40 + i)})
				_, _ = ec.RouteExplicitWithLen(&firewall.Packet{RemoteAddr: dst}, 64)
				_ = ec.RouteSetStats()
				_ = ec.RecentDecisions()
			}
		}(g)
	}
	wg.Wait()

	decisions := ec.RecentDecisions()
	assert.Len(t, decisions, recentDecisionsCap)

	// Create Interface with tunnel counters and DirectForwarder cleanly distinct.
	df, err := NewDirectForwarder(DirectForwarderOptions{
		Logger:         l,
		VPNNetworks:    []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")},
		FallbackMTU:    1380,
		DisableMetrics: true,
		SendReply:      func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = df.Close() })

	// Nil DirectForwarder.Status() must be nil-safe.
	var nilDF *DirectForwarder
	assert.Nil(t, nilDF.Status())

	df.HandlePacket(buildIPv4(netip.MustParseAddr("10.42.0.2"), netip.MustParseAddr("198.51.100.42"), udpDatagram))

	ifce := &Interface{
		hostMap:    NewHostMapFromConfig(l, config.NewC(l)),
		exitClient: ec,
		directFwd:  df,
		createTime: time.Now().Add(-15 * time.Second),
		version:    "0.4.3-test",
		l:          l,
	}
	ifce.tunnelRxPackets.Add(7)
	ifce.tunnelRxBytes.Add(7000)
	ifce.tunnelTxPackets.Add(5)
	ifce.tunnelTxBytes.Add(4200)

	ctrl := &Control{f: ifce, l: l}
	assert.Equal(t, TunnelTrafficStats{RxPackets: 7, TxPackets: 5, RxBytes: 7000, TxBytes: 4200}, ctrl.TrafficStats())

	// Verify statusReport carries optional directFwd when active and omits when nil.
	sSrv := &statusServer{c: config.NewC(l), ctrl: ctrl, started: time.Now(), buildVersion: "0.4.3-test"}
	rep := sSrv.report()
	require.NotNil(t, rep.DirectFwd)
	assert.True(t, rep.DirectFwd.Enabled)
	assert.Equal(t, int64(1), rep.DirectFwd.RxPackets)

	ifce.directFwd = nil
	repNoDF := sSrv.report()
	assert.Nil(t, repNoDF.DirectFwd)
	rawStatus, err := json.Marshal(repNoDF)
	require.NoError(t, err)
	assert.NotContains(t, string(rawStatus), "directFwd")
	ifce.directFwd = df

	cfg := defaultVpnPanelConfig()
	cfg.Enabled = true
	cfg.Listen = "127.0.0.1:0"
	cfg.StateDir = t.TempDir()
	p, err := newVpnPanelFromConfig(context.Background(), l, nil, ctrl, cfg, newMockVpnOSDriver())
	require.NoError(t, err)

	h := p.handler()
	req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	req.Host = "127.0.0.1:4288"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var stats vpnPanelStatsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &stats))
	assert.GreaterOrEqual(t, stats.UptimeSec, int64(14))
	assert.Equal(t, uint64(7), stats.Tunnel.RxPackets)
	assert.Equal(t, uint64(5), stats.Tunnel.TxPackets)
	assert.Equal(t, uint64(7000), stats.Tunnel.RxBytes)
	assert.Equal(t, uint64(4200), stats.Tunnel.TxBytes)
	require.NotNil(t, stats.Direct)
	assert.Equal(t, int64(1), stats.Direct.TxPackets)
	assert.Greater(t, stats.Direct.TxBytes, int64(0))
	assert.Equal(t, int64(0), stats.Direct.RxPackets)
	assert.Equal(t, int64(0), stats.Direct.RxBytes)
	require.Len(t, stats.RouteSets, 2)
	assert.Equal(t, "local_direct", stats.RouteSets[0].Name)
	assert.Equal(t, "direct", stats.RouteSets[0].Action)
	assert.Equal(t, uint64(3+160), stats.RouteSets[0].Packets)
	assert.Equal(t, uint64(120+280+100+160*64), stats.RouteSets[0].Bytes)
	assert.Equal(t, uint64(1700000002), stats.RouteSets[0].LastHitUnix)
	assert.Equal(t, "corp_via", stats.RouteSets[1].Name)
	assert.Equal(t, "via", stats.RouteSets[1].Action)
	assert.Equal(t, uint64(1), stats.RouteSets[1].Packets)
	assert.Equal(t, uint64(500), stats.RouteSets[1].Bytes)
	assert.Equal(t, uint64(1700000000), stats.RouteSets[1].LastHitUnix)
	assert.Len(t, stats.RecentDecisions, recentDecisionsCap)

	// HEAD /api/stats
	headReq := httptest.NewRequest(http.MethodHead, "/api/stats", nil)
	headReq.Host = "127.0.0.1:4288"
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, headReq)
	assert.Equal(t, http.StatusOK, headRec.Code)
	assert.Empty(t, headRec.Body.Bytes())
}

func TestExitClient_RecentDecisionsDedup(t *testing.T) {
	l := test.NewLogger()
	var nowUnix atomic.Int64
	nowUnix.Store(1700000100)

	exitA := netip.MustParseAddr("10.42.0.10")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			DefaultAction:  "exit",
			Exits:          []netip.Addr{exitA},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Direct: true},
			},
		},
		Logger: l,
		Now:    func() time.Time { return time.Unix(nowUnix.Load(), 0) },
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ec.Close() })

	pkt := &firewall.Packet{RemoteAddr: netip.MustParseAddr("198.51.100.9")}
	ec.RouteExplicit(pkt)
	nowUnix.Add(1) // 1s later -> still within 2s dedup window
	ec.RouteExplicit(pkt)
	require.Len(t, ec.RecentDecisions(), 1)

	nowUnix.Add(1) // 2s since first -> recorded again
	ec.RouteExplicit(pkt)
	decs := ec.RecentDecisions()
	require.Len(t, decs, 2)
	assert.Equal(t, int64(1700000102), decs[0].TsUnix)
	assert.Equal(t, "198.51.100.9", decs[0].DstIP)
	assert.Equal(t, "direct", decs[0].Decision)
	assert.Equal(t, "layer3:static_split", decs[0].Layer)
	assert.Equal(t, "", decs[0].RouteSet)
	assert.Equal(t, "", decs[0].Via)
	assert.Equal(t, int64(1700000100), decs[1].TsUnix)
}

func TestVpnPanel_ReloadAndConfigInfoAPI(t *testing.T) {
	l := logging.NewLogger(io.Discard)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "config.yml")

	secretSentinel := "PRIVATE-KEY-MATERIAL-DO-NOT-LEAK"
	writeCfg := func(listen string, dnsIP string, extra string) {
		body := fmt.Sprintf(`
# %s
vpn_panel:
  enabled: true
  listen: %s
  state_dir: %s
  dns:
    - %s
%s
`, secretSentinel, listen, stateDir, dnsIP, extra)
		require.NoError(t, os.WriteFile(cfgPath, []byte(body), 0o600))
	}
	writeCfg("127.0.0.1:4288", "1.1.1.1", "")

	c := config.NewC(l)
	require.NoError(t, c.Load(cfgPath))
	assert.Equal(t, cfgPath, c.Path())

	cfg := defaultVpnPanelConfig()
	cfg.Enabled = true
	cfg.Listen = "127.0.0.1:4288"
	cfg.StateDir = stateDir
	cfg.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}

	ctrl := &Control{
		f: &Interface{version: "0.4.3-p3", l: l},
		l: l,
	}
	p, err := newVpnPanelFromConfig(context.Background(), l, c, ctrl, cfg, newMockVpnOSDriver())
	require.NoError(t, err)

	h := p.handler()

	// GET /api/config/info: strictly non-secret metadata.
	infoReq := httptest.NewRequest(http.MethodGet, "/api/config/info", nil)
	infoReq.Host = "127.0.0.1:4288"
	infoRec := httptest.NewRecorder()
	h.ServeHTTP(infoRec, infoReq)
	require.Equal(t, http.StatusOK, infoRec.Code)
	assert.NotContains(t, infoRec.Body.String(), secretSentinel)

	var info vpnPanelConfigInfoResponse
	require.NoError(t, json.Unmarshal(infoRec.Body.Bytes(), &info))
	assert.Equal(t, cfgPath, info.ConfigPath)
	assert.Equal(t, stateDir, info.StateDir)
	assert.NotEmpty(t, info.BinaryPath)
	assert.Equal(t, "0.4.3-p3", info.Version)
	assert.Equal(t, os.Getpid(), info.PID)
	assert.True(t, info.CanReload)

	// HEAD /api/config/info
	headInfoReq := httptest.NewRequest(http.MethodHead, "/api/config/info", nil)
	headInfoReq.Host = "127.0.0.1:4288"
	headInfoRec := httptest.NewRecorder()
	h.ServeHTTP(headInfoRec, headInfoReq)
	assert.Equal(t, http.StatusOK, headInfoRec.Code)
	assert.Empty(t, headInfoRec.Body.Bytes())

	// POST /api/reload without CSRF token -> 403
	noCSRF := httptest.NewRequest(http.MethodPost, "/api/reload", nil)
	noCSRF.Host = "127.0.0.1:4288"
	noCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFRec, noCSRF)
	assert.Equal(t, http.StatusForbidden, noCSRFRec.Code)

	// POST /api/reload with bad Origin -> 403
	badOrigin := httptest.NewRequest(http.MethodPost, "/api/reload", nil)
	badOrigin.Host = "127.0.0.1:4288"
	badOrigin.Header.Set("X-Nebula-Token", p.csrfToken)
	badOrigin.Header.Set("Origin", "http://example.com")
	badOriginRec := httptest.NewRecorder()
	h.ServeHTTP(badOriginRec, badOrigin)
	assert.Equal(t, http.StatusForbidden, badOriginRec.Code)

	// Live reload changing reloadable key (vpn_panel.dns) -> 200 ok, restartRequired=false
	writeCfg("127.0.0.1:4288", "9.9.9.9", "")
	relReq := httptest.NewRequest(http.MethodPost, "/api/reload", nil)
	relReq.Host = "127.0.0.1:4288"
	relReq.Header.Set("X-Nebula-Token", p.csrfToken)
	relReq.Header.Set("Origin", "http://127.0.0.1:4288")
	relRec := httptest.NewRecorder()
	h.ServeHTTP(relRec, relReq)
	require.Equal(t, http.StatusOK, relRec.Code)

	var relResp vpnPanelReloadResponse
	require.NoError(t, json.Unmarshal(relRec.Body.Bytes(), &relResp))
	assert.True(t, relResp.OK)
	assert.False(t, relResp.RestartRequired)
	assert.Empty(t, relResp.RestartKeys)
	assert.Empty(t, relResp.Error)
	assert.Equal(t, []string{"9.9.9.9"}, relResp.State.DNSServers)

	// Live reload changing startup-only key (vpn_panel.listen) -> 200 ok, restartRequired=true
	writeCfg("127.0.0.1:4299", "9.9.9.9", "")
	relReq2 := httptest.NewRequest(http.MethodPost, "/api/reload", nil)
	relReq2.Host = "127.0.0.1:4288"
	relReq2.Header.Set("X-Nebula-Token", p.csrfToken)
	relRec2 := httptest.NewRecorder()
	h.ServeHTTP(relRec2, relReq2)
	require.Equal(t, http.StatusOK, relRec2.Code)

	var relResp2 vpnPanelReloadResponse
	require.NoError(t, json.Unmarshal(relRec2.Body.Bytes(), &relResp2))
	assert.True(t, relResp2.OK)
	assert.True(t, relResp2.RestartRequired)
	assert.Contains(t, relResp2.RestartKeys, "vpn_panel.listen")

	// Broken YAML -> 422 with ok=false and error message
	require.NoError(t, os.WriteFile(cfgPath, []byte(":::broken yaml\n\t[\n"), 0o600))
	badYamlReq := httptest.NewRequest(http.MethodPost, "/api/reload", nil)
	badYamlReq.Host = "127.0.0.1:4288"
	badYamlReq.Header.Set("X-Nebula-Token", p.csrfToken)
	badYamlRec := httptest.NewRecorder()
	h.ServeHTTP(badYamlRec, badYamlReq)
	require.Equal(t, http.StatusUnprocessableEntity, badYamlRec.Code)

	var badYamlResp vpnPanelReloadResponse
	require.NoError(t, json.Unmarshal(badYamlRec.Body.Bytes(), &badYamlResp))
	assert.False(t, badYamlResp.OK)
	assert.NotEmpty(t, badYamlResp.Error)

	// Callback failure -> 500
	writeCfg("127.0.0.1:4299", "9.9.9.9", "")
	c.RegisterReloadCallback(func(_ *config.C, r *config.Reload) {
		r.Failed()
	})
	failCBReq := httptest.NewRequest(http.MethodPost, "/api/reload", nil)
	failCBReq.Host = "127.0.0.1:4288"
	failCBReq.Header.Set("X-Nebula-Token", p.csrfToken)
	failCBRec := httptest.NewRecorder()
	h.ServeHTTP(failCBRec, failCBReq)
	require.Equal(t, http.StatusInternalServerError, failCBRec.Code)

	var failCBResp vpnPanelReloadResponse
	require.NoError(t, json.Unmarshal(failCBRec.Body.Bytes(), &failCBResp))
	assert.False(t, failCBResp.OK)
	assert.NotEmpty(t, failCBResp.Error)

	// Panel with nil config -> canReload=false, POST /api/reload -> 422
	pNoCfg, err := newVpnPanelFromConfig(context.Background(), l, nil, nil, cfg, newMockVpnOSDriver())
	require.NoError(t, err)
	hNoCfg := pNoCfg.handler()

	infoNoCfgReq := httptest.NewRequest(http.MethodGet, "/api/config/info", nil)
	infoNoCfgReq.Host = "127.0.0.1:4288"
	infoNoCfgRec := httptest.NewRecorder()
	hNoCfg.ServeHTTP(infoNoCfgRec, infoNoCfgReq)
	require.Equal(t, http.StatusOK, infoNoCfgRec.Code)
	var noCfgInfo vpnPanelConfigInfoResponse
	require.NoError(t, json.Unmarshal(infoNoCfgRec.Body.Bytes(), &noCfgInfo))
	assert.False(t, noCfgInfo.CanReload)
	assert.Empty(t, noCfgInfo.ConfigPath)

	relNoCfgReq := httptest.NewRequest(http.MethodPost, "/api/reload", nil)
	relNoCfgReq.Host = "127.0.0.1:4288"
	relNoCfgReq.Header.Set("X-Nebula-Token", pNoCfg.csrfToken)
	relNoCfgRec := httptest.NewRecorder()
	hNoCfg.ServeHTTP(relNoCfgRec, relNoCfgReq)
	assert.Equal(t, http.StatusUnprocessableEntity, relNoCfgRec.Code)
}

func TestVpnPanel_ConcurrentReloadAndState(t *testing.T) {
	l := logging.NewLogger(io.Discard)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "config.yml")

	body := fmt.Sprintf(`
tun:
  dev: utun9
listen:
  so_mark: 42
vpn_panel:
  enabled: true
  listen: 127.0.0.1:4288
  state_dir: %s
  dns:
    - 1.1.1.1
`, stateDir)
	require.NoError(t, os.WriteFile(cfgPath, []byte(body), 0o600))

	c := config.NewC(l)
	require.NoError(t, c.Load(cfgPath))
	c.RegisterReloadCallback(func(cfg *config.C, r *config.Reload) {
		_ = cfg.GetString("tun.dev", "")
		_ = cfg.GetInt("listen.so_mark", 0)
		r.RestartRequiredIfChanged("vpn_panel.listen")
	})

	cfg := defaultVpnPanelConfig()
	cfg.Enabled = true
	cfg.Listen = "127.0.0.1:4288"
	cfg.StateDir = stateDir
	cfg.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}

	ctrl := &Control{
		f: &Interface{version: "0.4.3-p3", l: l},
		l: l,
	}
	p, err := newVpnPanelFromConfig(context.Background(), l, c, ctrl, cfg, newMockVpnOSDriver())
	require.NoError(t, err)
	h := p.handler()

	const iterations = 50
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			req := httptest.NewRequest(http.MethodPost, "/api/reload", nil)
			req.Host = "127.0.0.1:4288"
			req.Header.Set("X-Nebula-Token", p.csrfToken)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
			req.Host = "127.0.0.1:4288"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)
		}
	}()
	wg.Wait()
}
