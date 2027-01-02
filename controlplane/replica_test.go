package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReplica_PrimaryToMirrorSyncWithoutPrivateKey(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	// Upstream server serving a route-set and a release binary.
	routeData := []byte("198.51.100.0/24\n")
	binPayload := []byte("dabula-linux-amd64-v1.0.0-binary")
	binSum := sha256.Sum256(binPayload)
	binHex := hex.EncodeToString(binSum[:])

	upstreamTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/office.txt":
			_, _ = w.Write(routeData)
		case "/SHA256SUMS":
			_, _ = w.Write([]byte(binHex + "  dabula-linux-amd64\n"))
		case "/dabula-linux-amd64":
			_, _ = w.Write(binPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamTS.Close()

	primaryStore := NewStore(t.TempDir())
	topo := makeRealisticTopology()
	topo.RouteSetSources = map[string]RouteSetSourceSpec{
		"office-cidrs": {
			Type: "cidr",
			URL:  upstreamTS.URL + "/office.txt",
		},
	}
	_, err = primaryStore.Save(topo)
	require.NoError(t, err)

	binMirror, err := NewBinaryMirror(BinaryMirrorConfig{
		ReleasesDir:                  t.TempDir(),
		UpstreamBaseURL:              upstreamTS.URL,
		Version:                      "v1.0.0",
		AllowInsecureUpstreamForTest: true,
	})
	require.NoError(t, err)
	_, err = binMirror.SyncRelease(context.Background(), "v1.0.0", []string{"linux/amd64"})
	require.NoError(t, err)

	primarySrv, err := NewServer(ServerConfig{
		Store:                        primaryStore,
		SigningKey:                   priv,
		AdminToken:                   "primary-admin",
		BinaryMirror:                 binMirror,
		AllowLoopbackRouteSetForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, primarySrv.RouteSetMirror().RefreshOnce(context.Background()))

	primaryTS := httptest.NewServer(primarySrv.AdminHandler())
	defer primaryTS.Close()

	// Mirror has NO primary signing private key at all!
	mirrorStore := NewStore(t.TempDir())
	mirrorSrv, err := NewServer(ServerConfig{
		Store:             mirrorStore,
		Role:              "mirror",
		PrimaryURL:        primaryTS.URL,
		TrustedPublicKeys: []ed25519.PublicKey{pub},
		AdminToken:        "mirror-admin",
	})
	require.NoError(t, err)
	require.Nil(t, mirrorSrv.signingKey)

	// Pull snapshot from primary.
	require.NoError(t, mirrorSrv.replica.SyncOnce(context.Background()))

	// Verify topology persisted on mirror.
	mirroredTopo, err := mirrorStore.Load()
	require.NoError(t, err)
	require.Equal(t, uint64(1), mirroredTopo.Rev)

	// Mirror serves pre-signed SignedConfigBundle on /api/cp/sync/bundle without private key.
	reqBundle := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id=desk-1", nil)
	reqBundle.RemoteAddr = "10.100.0.50:50000"
	recBundle := httptest.NewRecorder()
	mirrorSrv.AdminHandler().ServeHTTP(recBundle, reqBundle)
	require.Equal(t, http.StatusOK, recBundle.Code)

	var bundle SignedConfigBundle
	require.NoError(t, json.Unmarshal(recBundle.Body.Bytes(), &bundle))
	require.NoError(t, bundle.VerifyForNode(pub, "example-mesh", "desk-1", 0))

	// Mirror serves mirrored route-set manifest and file.
	reqMan := httptest.NewRequest(http.MethodGet, "/api/cp/sync/route-sets/manifest?node_id=desk-1", nil)
	reqMan.RemoteAddr = "10.100.0.50:50000"
	recMan := httptest.NewRecorder()
	mirrorSrv.AdminHandler().ServeHTTP(recMan, reqMan)
	require.Equal(t, http.StatusOK, recMan.Code)

	var signedMan SignedRouteSetManifest
	require.NoError(t, json.Unmarshal(recMan.Body.Bytes(), &signedMan))
	payload, _, err := VerifyRouteSetManifest(&signedMan, pub, "example-mesh", time.Now().UTC(), false)
	require.NoError(t, err)
	require.Len(t, payload.Assets, 1)
	require.Equal(t, "office-cidrs", payload.Assets[0].Name)

	// Mirror serves mirrored binary via in-mesh /api/cp/sync/bin/.
	reqBin := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bin/linux/amd64?node_id=desk-1", nil)
	reqBin.RemoteAddr = "10.100.0.50:50000"
	recBin := httptest.NewRecorder()
	mirrorSrv.AdminHandler().ServeHTTP(recBin, reqBin)
	require.Equal(t, http.StatusOK, recBin.Code)
	require.Equal(t, binPayload, recBin.Body.Bytes())
	require.Equal(t, binHex, recBin.Header().Get("X-Dabula-SHA256"))

	// Primary snapshot endpoint returns 304 when since_rev=1.
	rr304 := httptest.NewRecorder()
	req304 := httptest.NewRequest(http.MethodGet, "/api/cp/replica/snapshot?since_rev=1", nil)
	req304.RemoteAddr = "10.100.0.1:4299" // active lighthouse IP
	primarySrv.AdminHandler().ServeHTTP(rr304, req304)
	require.Equal(t, http.StatusNotModified, rr304.Code)

	// Primary snapshot endpoint rejects untrusted remote IP without admin token.
	rr403 := httptest.NewRecorder()
	req403 := httptest.NewRequest(http.MethodGet, "/api/cp/replica/snapshot?since_rev=0", nil)
	req403.RemoteAddr = "198.51.100.99:12345"
	primarySrv.AdminHandler().ServeHTTP(rr403, req403)
	require.Equal(t, http.StatusForbidden, rr403.Code)
}

func TestReplica_MirrorRejectsAdminWrites(t *testing.T) {
	pub, _, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	mirrorStore := NewStore(t.TempDir())
	_, err = mirrorStore.Save(makeRealisticTopology())
	require.NoError(t, err)

	mirrorSrv, err := NewServer(ServerConfig{
		Store:             mirrorStore,
		Role:              "mirror",
		TrustedPublicKeys: []ed25519.PublicKey{pub},
		AdminToken:        "mirror-admin",
	})
	require.NoError(t, err)

	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPut, "/api/cp/topology", map[string]any{"topology": makeRealisticTopology()}},
		{http.MethodPost, "/api/cp/rollback/1", nil},
		{http.MethodPut, "/api/cp/nodes/desk-1/runtime", RuntimePolicy{DefaultAction: "direct"}},
		{http.MethodPut, "/api/cp/profiles/desktop/runtime", RuntimePolicy{DefaultAction: "exit"}},
	}

	for _, tc := range cases {
		rec := doAdminReq(t, mirrorSrv.AdminHandler(), tc.method, tc.path, "mirror-admin", tc.body)
		require.Equal(t, http.StatusConflict, rec.Code, "expected 409 on %s %s", tc.method, tc.path)
		var resp map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Equal(t, "control plane is in mirror mode; write to primary", resp["error"])
	}
}

func TestReplica_RejectsInvalidSignatureAndStaleRev(t *testing.T) {
	trustedPub, trustedPriv, err := GenerateSigningKeyPair()
	require.NoError(t, err)
	_, roguePriv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	topo := makeRealisticTopology()
	topo.Rev = 2
	rawYAML := ""
	{
		st := NewStore(t.TempDir())
		_, err := st.Save(topo)
		require.NoError(t, err)
		b, err := os.ReadFile(st.TopologyPath())
		require.NoError(t, err)
		rawYAML = string(b)
	}

	compiled, err := CompileAll(topo, CompileOptions{SigningKey: trustedPriv, IssuedAt: time.Now().UTC()})
	require.NoError(t, err)
	bundles := make(map[string]*SignedConfigBundle, len(compiled))
	for id, cn := range compiled {
		bundles[id] = cn.Bundle
	}

	// 1. Snapshot signed by rogue key -> rejected.
	rogueSnap := &ReplicaSnapshot{
		Rev:          2,
		TopologyYAML: rawYAML,
		Bundles:      bundles,
		SignedAt:     time.Now().UTC(),
	}
	require.NoError(t, rogueSnap.Sign(roguePriv))

	var serveSnap *ReplicaSnapshot = rogueSnap
	fakePrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, serveSnap)
	}))
	defer fakePrimary.Close()

	mirrorStore := NewStore(t.TempDir())
	mirrorSrv, err := NewServer(ServerConfig{
		Store:             mirrorStore,
		Role:              "mirror",
		PrimaryURL:        fakePrimary.URL,
		TrustedPublicKeys: []ed25519.PublicKey{trustedPub},
	})
	require.NoError(t, err)

	err = mirrorSrv.replica.SyncOnce(context.Background())
	require.Error(t, err)
	require.ErrorIs(t, err, ErrInvalidSignature)

	// 2. Valid snapshot rev 2 succeeds, then stale rev 1 is rejected.
	validSnap2 := &ReplicaSnapshot{
		Rev:          2,
		TopologyYAML: rawYAML,
		Bundles:      bundles,
		SignedAt:     time.Now().UTC(),
	}
	require.NoError(t, validSnap2.Sign(trustedPriv))
	serveSnap = validSnap2
	require.NoError(t, mirrorSrv.replica.SyncOnce(context.Background()))

	topo1 := makeRealisticTopology()
	topo1.Rev = 1
	st1 := NewStore(t.TempDir())
	_, err = st1.Save(topo1)
	require.NoError(t, err)
	raw1, err := os.ReadFile(st1.TopologyPath())
	require.NoError(t, err)
	comp1, err := CompileAll(topo1, CompileOptions{SigningKey: trustedPriv, IssuedAt: time.Now().UTC()})
	require.NoError(t, err)
	b1 := make(map[string]*SignedConfigBundle, len(comp1))
	for id, cn := range comp1 {
		b1[id] = cn.Bundle
	}
	staleSnap1 := &ReplicaSnapshot{
		Rev:          1,
		TopologyYAML: string(raw1),
		Bundles:      b1,
		SignedAt:     time.Now().UTC(),
	}
	require.NoError(t, staleSnap1.Sign(trustedPriv))
	serveSnap = staleSnap1

	err = mirrorSrv.replica.SyncOnce(context.Background())
	require.Error(t, err)
	require.ErrorIs(t, err, ErrBundleStaleRev)
}

func TestReplica_AsyncNotifyAndFleetForwarding(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	primaryStore := NewStore(t.TempDir())
	_, err = primaryStore.Save(makeRealisticTopology())
	require.NoError(t, err)
	primarySrv, err := NewServer(ServerConfig{
		Listen:     "127.0.0.1:0",
		Store:      primaryStore,
		SigningKey: priv,
		AdminToken: "primary-admin",
	})
	require.NoError(t, err)

	primaryCtx, primaryCancel := context.WithCancel(context.Background())
	defer primaryCancel()
	primaryErrCh := make(chan error, 1)
	go func() { primaryErrCh <- primarySrv.Start(primaryCtx) }()
	require.Eventually(t, func() bool { return primarySrv.AdminBoundAddr() != "" }, 2*time.Second, 10*time.Millisecond)
	primaryURL := "http://" + primarySrv.AdminBoundAddr()

	mirrorStore := NewStore(t.TempDir())
	mirrorSrv, err := NewServer(ServerConfig{
		Listen:              "127.0.0.1:0",
		Store:               mirrorStore,
		Role:                "mirror",
		PrimaryURL:          primaryURL,
		Peers:               []string{primaryURL},
		TrustedPublicKeys:   []ed25519.PublicKey{pub},
		AdminToken:          "mirror-admin",
		ReplicaPollInterval: 10 * time.Minute,
	})
	require.NoError(t, err)

	mirrorCtx, mirrorCancel := context.WithCancel(context.Background())
	defer mirrorCancel()
	mirrorErrCh := make(chan error, 1)
	go func() { mirrorErrCh <- mirrorSrv.Start(mirrorCtx) }()
	require.Eventually(t, func() bool { return mirrorSrv.AdminBoundAddr() != "" }, 2*time.Second, 10*time.Millisecond)
	mirrorURL := "http://" + mirrorSrv.AdminBoundAddr()

	// Wait for initial mirror sync (rev 1).
	require.Eventually(t, func() bool {
		cur, loadErr := mirrorStore.Load()
		return loadErr == nil && cur.Rev == 1
	}, 3*time.Second, 20*time.Millisecond)

	// Register mirrorURL as a replication peer in topology on primary -> rev 2.
	topo2 := makeRealisticTopology()
	topo2.Network.ControlPlane.Replication = &ControlPlaneReplicationConfig{
		Role:  "primary",
		Peers: []string{mirrorURL},
	}
	recTopo := doAdminReq(t, primarySrv.AdminHandler(), http.MethodPut, "/api/cp/topology", "primary-admin", map[string]any{"topology": topo2})
	require.Equal(t, http.StatusOK, recTopo.Code)

	require.Eventually(t, func() bool {
		cur, loadErr := mirrorStore.Load()
		return loadErr == nil && cur.Rev == 2
	}, 3*time.Second, 20*time.Millisecond)

	// Update node runtime policy on primary -> bumps to rev 3 & triggers async notify to mirror!
	rp := RuntimePolicy{
		DefaultAction: "direct",
		Exits:         []string{"gw-eu-1"},
		ForceApply:    true,
	}
	rec := doAdminReq(t, primarySrv.AdminHandler(), http.MethodPut, "/api/cp/nodes/desk-1/runtime", "primary-admin", rp)
	require.Equal(t, http.StatusOK, rec.Code)

	var rtResp struct {
		Rev       uint64 `json:"rev"`
		PolicyRev uint64 `json:"policy_rev"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rtResp))
	require.Equal(t, uint64(3), rtResp.Rev)
	require.Greater(t, rtResp.PolicyRev, uint64(0))

	// Mirror should receive notify and sync rev 3 quickly (without waiting 10m poll).
	require.Eventually(t, func() bool {
		cur, loadErr := mirrorStore.Load()
		return loadErr == nil && cur.Rev == 3
	}, 3*time.Second, 20*time.Millisecond)

	// Send sync ack with expanded telemetry to mirror -> mirror forwards to primary!
	vpnOn := true
	ksOn := true
	ackReq := SyncAckRequest{
		NodeID:               "desk-1",
		Rev:                  3,
		BinaryVersion:        "v1.2.3",
		BinaryUpdateStatus:   "applied",
		BinaryRollbackReason: "",
		PolicyRev:            rtResp.PolicyRev,
		VPNEnabled:           &vpnOn,
		ActiveExit:           "10.100.0.2",
		DefaultAction:        "direct",
		Killswitch:           &ksOn,
	}
	ackBytes, _ := json.Marshal(ackReq)
	httpReq, err := http.NewRequest(http.MethodPost, mirrorURL+"/api/cp/sync/ack", bytes.NewReader(ackBytes))
	require.NoError(t, err)
	httpReq.Header.Set("Content-Type", "application/json")
	ackResp, err := http.DefaultClient.Do(httpReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, ackResp.StatusCode)
	_ = ackResp.Body.Close()

	// Primary's GET /api/cp/fleet should show desk-1 online with all forwarded telemetry!
	require.Eventually(t, func() bool {
		fleetReq, _ := http.NewRequest(http.MethodGet, primaryURL+"/api/cp/fleet", nil)
		fleetReq.Header.Set(adminTokenHeader, "primary-admin")
		resp, err := http.DefaultClient.Do(fleetReq)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var body struct {
			Nodes []FleetNodeStatus `json:"nodes"`
		}
		if json.NewDecoder(resp.Body).Decode(&body) != nil {
			return false
		}
		for _, n := range body.Nodes {
			if n.NodeID == "desk-1" && n.Online && n.Rev == 3 &&
				n.BinaryUpdateStatus == "applied" && n.PolicyRev == rtResp.PolicyRev &&
				n.VPNEnabled != nil && *n.VPNEnabled &&
				n.Killswitch != nil && *n.Killswitch &&
				n.ActiveExit == "10.100.0.2" && n.DefaultAction == "direct" {
				return true
			}
		}
		return false
	}, 3*time.Second, 20*time.Millisecond)

	require.NoError(t, primarySrv.Close())
	require.NoError(t, <-primaryErrCh)
	require.NoError(t, mirrorSrv.Close())
	require.NoError(t, <-mirrorErrCh)
}

func TestInMeshBinaryMirror_AndReleaseAdminAPIs(t *testing.T) {
	_, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	v2Linux := []byte("dabula-linux-amd64-v2.0.0")
	v2Sum := sha256.Sum256(v2Linux)
	v2Hex := hex.EncodeToString(v2Sum[:])

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2.0.0/SHA256SUMS":
			_, _ = w.Write([]byte(v2Hex + "  dabula-linux-amd64\n"))
		case "/v2.0.0/dabula-linux-amd64":
			_, _ = w.Write(v2Linux)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	store := NewStore(t.TempDir())
	_, err = store.Save(makeRealisticTopology())
	require.NoError(t, err)

	binMirror, err := NewBinaryMirror(BinaryMirrorConfig{
		ReleasesDir:                  t.TempDir(),
		UpstreamBaseURL:              upstream.URL,
		AllowInsecureUpstreamForTest: true,
	})
	require.NoError(t, err)

	srv, err := NewServer(ServerConfig{
		Store:        store,
		SigningKey:   priv,
		AdminToken:   "admin-tok",
		BinaryMirror: binMirror,
	})
	require.NoError(t, err)

	// 1. Trigger POST /api/cp/releases/sync for v2.0.0.
	recSync := doAdminReq(t, srv.AdminHandler(), http.MethodPost, "/api/cp/releases/sync", "admin-tok", map[string]any{
		"version": "v2.0.0",
	})
	require.Equal(t, http.StatusOK, recSync.Code)

	// 2. GET /api/cp/releases lists v2.0.0 and cached linux/amd64 hash.
	recList := doAdminReq(t, srv.AdminHandler(), http.MethodGet, "/api/cp/releases", "admin-tok", nil)
	require.Equal(t, http.StatusOK, recList.Code)
	var listResp struct {
		Version    string                    `json:"version"`
		SHA256SUMS string                    `json:"sha256sums"`
		Targets    []BinaryReleaseTargetInfo `json:"targets"`
	}
	require.NoError(t, json.Unmarshal(recList.Body.Bytes(), &listResp))
	require.Equal(t, "v2.0.0", listResp.Version)
	require.Contains(t, listResp.SHA256SUMS, v2Hex+"  dabula-linux-amd64")

	// 3. In-mesh /api/cp/sync/bin/{os}/{arch} enforces node auth & serves binary.
	reqBadIP := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bin/linux/amd64?node_id=desk-1", nil)
	reqBadIP.RemoteAddr = "10.100.0.99:5555"
	recBadIP := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recBadIP, reqBadIP)
	require.Equal(t, http.StatusForbidden, recBadIP.Code)

	reqSums := httptest.NewRequest(http.MethodHead, "/api/cp/sync/bin/SHA256SUMS?node_id=desk-1", nil)
	reqSums.RemoteAddr = "10.100.0.50:5555"
	recSums := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recSums, reqSums)
	require.Equal(t, http.StatusOK, recSums.Code)

	reqGet := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bin/linux/amd64?node_id=desk-1", nil)
	reqGet.RemoteAddr = "10.100.0.50:5555"
	recGet := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recGet, reqGet)
	require.Equal(t, http.StatusOK, recGet.Code)
	require.Equal(t, v2Linux, recGet.Body.Bytes())
	require.Equal(t, v2Hex, recGet.Header().Get("X-Dabula-SHA256"))

	// 4. PUT /api/cp/profiles/{name}/runtime updates profile and compiled bundle.
	recProf := doAdminReq(t, srv.AdminHandler(), http.MethodPut, "/api/cp/profiles/desktop/runtime", "admin-tok", RuntimePolicy{
		DefaultAction:  "exit",
		RoutingProfile: "full-tunnel",
		ForceApply:     true,
	})
	require.Equal(t, http.StatusOK, recProf.Code)

	reqBundle := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id=desk-1", nil)
	reqBundle.RemoteAddr = "10.100.0.50:5555"
	recBundle := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recBundle, reqBundle)
	require.Equal(t, http.StatusOK, recBundle.Code)
	var b SignedConfigBundle
	require.NoError(t, json.Unmarshal(recBundle.Body.Bytes(), &b))
	require.NotNil(t, b.RuntimePolicy)
	require.Equal(t, "exit", b.RuntimePolicy.DefaultAction)
	require.Equal(t, "full-tunnel", b.RuntimePolicy.RoutingProfile)
	require.True(t, b.RuntimePolicy.ForceApply)
	require.Greater(t, b.RuntimePolicy.PolicyRev, uint64(0))

	// Unused imports check helper
	_ = strings.TrimSpace("")
	_ = io.Discard
	_ = filepath.Join("", "")
}

func TestReplica_HardeningFixes(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	binPayload := []byte("dabula-linux-amd64-v1.0.0-binary")
	binSum := sha256.Sum256(binPayload)
	binHex := hex.EncodeToString(binSum[:])

	upstreamTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS":
			_, _ = w.Write([]byte(binHex + "  dabula-linux-amd64\n"))
		case "/dabula-linux-amd64":
			_, _ = w.Write(binPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamTS.Close()

	primaryStore := NewStore(t.TempDir())
	topo := makeRealisticTopology()
	_, err = primaryStore.Save(topo)
	require.NoError(t, err)

	binMirror, err := NewBinaryMirror(BinaryMirrorConfig{
		ReleasesDir:                  t.TempDir(),
		UpstreamBaseURL:              upstreamTS.URL,
		Version:                      "v1.0.0",
		AllowInsecureUpstreamForTest: true,
	})
	require.NoError(t, err)
	_, err = binMirror.SyncRelease(context.Background(), "v1.0.0", []string{"linux/amd64"})
	require.NoError(t, err)

	primarySrv, err := NewServer(ServerConfig{
		Store:                        primaryStore,
		SigningKey:                   priv,
		AdminToken:                   "primary-admin",
		BinaryMirror:                 binMirror,
		AllowLoopbackRouteSetForTest: true,
	})
	require.NoError(t, err)

	// 1. Empty since_bin_sha must NOT return 304 when primary has BinarySHA256SUMS.
	reqSnap := httptest.NewRequest(http.MethodGet, "/api/cp/replica/snapshot?since_rev=1&since_manifest_rev=0&since_bin_sha=", nil)
	reqSnap.RemoteAddr = "127.0.0.1:50000"
	recSnap := httptest.NewRecorder()
	primarySrv.AdminHandler().ServeHTTP(recSnap, reqSnap)
	require.Equal(t, http.StatusOK, recSnap.Code)
	var snap ReplicaSnapshot
	require.NoError(t, json.Unmarshal(recSnap.Body.Bytes(), &snap))
	require.Contains(t, snap.BinarySHA256SUMS, binHex)

	// 2. Fresh mirror startup with missing topology.yaml returns 503 bootstrapping on bundle/topology reads.
	primaryTS := httptest.NewServer(primarySrv.AdminHandler())
	defer primaryTS.Close()

	mirrorStore := NewStore(t.TempDir())
	mirrorSrv, err := NewServer(ServerConfig{
		Store:             mirrorStore,
		Role:              "mirror",
		PrimaryURL:        primaryTS.URL,
		TrustedPublicKeys: []ed25519.PublicKey{pub},
		AdminToken:        "mirror-admin",
	})
	require.NoError(t, err)

	reqBootBundle := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id=desk-1", nil)
	reqBootBundle.RemoteAddr = "10.100.0.50:50000"
	recBootBundle := httptest.NewRecorder()
	mirrorSrv.AdminHandler().ServeHTTP(recBootBundle, reqBootBundle)
	require.Equal(t, http.StatusServiceUnavailable, recBootBundle.Code)
	require.Contains(t, recBootBundle.Body.String(), "mirror bootstrapping: waiting for initial snapshot")

	reqBootTopo := httptest.NewRequest(http.MethodGet, "/api/cp/topology", nil)
	reqBootTopo.Header.Set(adminTokenHeader, "mirror-admin")
	recBootTopo := httptest.NewRecorder()
	mirrorSrv.AdminHandler().ServeHTTP(recBootTopo, reqBootTopo)
	require.Equal(t, http.StatusServiceUnavailable, recBootTopo.Code)
	require.Contains(t, recBootTopo.Body.String(), "mirror bootstrapping: waiting for initial snapshot")

	// 3. Mirror returns 409 Conflict on force-rotate.
	recRot := doAdminReq(t, mirrorSrv.AdminHandler(), http.MethodPost, "/api/cp/nodes/desk-1/force-rotate", "mirror-admin", nil)
	require.Equal(t, http.StatusConflict, recRot.Code)

	// 4. SyncOnce populates topology.yaml and serves 200 on bundle/topology reads.
	require.NoError(t, mirrorSrv.replica.SyncOnce(context.Background()))
	reqAfter := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id=desk-1", nil)
	reqAfter.RemoteAddr = "10.100.0.50:50000"
	recAfter := httptest.NewRecorder()
	mirrorSrv.AdminHandler().ServeHTTP(recAfter, reqAfter)
	require.Equal(t, http.StatusOK, recAfter.Code)
}
