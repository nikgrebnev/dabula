package mobile

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/controlplane"
	"github.com/stretchr/testify/require"
)

func startRouteSetTestMultiNode(t *testing.T, netID, qr, dataDir string, cb PlatformCallback) *MultiNode {
	t.Helper()
	muxCfg := `{
		"tun_ip": "100.64.250.2",
		"default_network_id": "` + netID + `",
		"networks": [
			{
				"id": "` + netID + `",
				"name": "home",
				"qr": "` + qr + `",
				"primary": true,
				"panel_listen": "127.0.0.1:0",
				"status_listen": "127.0.0.1:0"
			}
		]
	}`
	tun := newMockTunIO()
	m, err := startMultiNodeWithIO(muxCfg, tun, dataDir, cb)
	require.NoError(t, err)
	return m
}

func gzipAndHashAsset(t *testing.T, raw []byte) (gzBytes []byte, rawHex string, gzHex string) {
	t.Helper()
	rawSum := sha256.Sum256(raw)
	rawHex = hex.EncodeToString(rawSum[:])

	var gbuf bytes.Buffer
	zw := gzip.NewWriter(&gbuf)
	_, err := zw.Write(raw)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	gzBytes = gbuf.Bytes()
	gzSum := sha256.Sum256(gzBytes)
	gzHex = hex.EncodeToString(gzSum[:])
	return gzBytes, rawHex, gzHex
}

func TestRouteSetBridge_SeedSyncedRouteSetsColdBootAndNoOpAfterLiveRev(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, qr, _ := buildSyncTestCAAndPhoneQR(t, "phone-rs-1", time.Now().Add(30*24*time.Hour))

	const netID = "corp-rs"
	cb := newSyncTestCallback()
	m := startRouteSetTestMultiNode(t, netID, qr, t.TempDir(), cb)
	defer func() { _ = m.Stop() }()

	// Cold-boot seed with an unloaded asset -> pending_sync=true, direct_suppressed=true.
	seedJSON := `{
		"default_action": "direct",
		"exit_groups": {
			"eu": {"label": "EU", "exits": ["10.100.0.20"]}
		},
		"route_sets": [
			{
				"name": "blocked-sites",
				"type": "cidr",
				"asset": "blocked-cidr",
				"action": "via",
				"exit_group": "eu"
			}
		]
	}`
	require.NoError(t, m.SeedSyncedRouteSets(netID, seedJSON))

	var st mobileRouteSetStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &st))
	require.True(t, st.PendingSync)
	require.True(t, st.DirectSuppressed)
	require.Equal(t, []string{"blocked-sites"}, st.BlockingRouteSets)
	require.Equal(t, "direct", st.DefaultAction)
	require.Len(t, st.RouteSets, 1)
	require.Equal(t, "blocked-sites", st.RouteSets[0].Name)

	// Serve live signed bundle (rev 1) + asset manifest + gzipped asset over HTTPS.
	assetRaw := []byte("203.0.113.0/24\n")
	assetGz, rawHex, gzHex := gzipAndHashAsset(t, assetRaw)
	manifest, err := controlplane.SignRouteSetManifest(controlplane.RouteSetManifestPayload{
		NetworkID:   netID,
		ManifestRev: 1,
		GeneratedAt: time.Now().UTC().Add(-time.Minute),
		ExpiresAt:   time.Now().UTC().Add(24 * time.Hour),
		Assets: []controlplane.RouteSetManifestAsset{
			{
				Name:      "live-cidr",
				Type:      "cidr",
				SHA256:    rawHex,
				SHA256Gz:  gzHex,
				SizeBytes: int64(len(assetRaw)),
			},
		},
	}, cpPriv)
	require.NoError(t, err)

	bundle := &controlplane.SignedConfigBundle{
		Rev:       1,
		NetworkID: netID,
		NodeID:    "phone-rs-1",
		IssuedAt:  time.Now().UTC().Add(-time.Minute),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		Hot: controlplane.HotConfigPatch{
			DefaultAction: "exit",
			Exits:         []string{"10.100.0.20"},
			ExitGroups: map[string]controlplane.ExitGroup{
				"eu":    {Label: "EU", Exits: []string{"10.100.0.20"}},
				"empty": {Label: "Empty", Exits: []string{}},
			},
			RouteSets: []controlplane.RouteSetRef{
				{
					Name:      "live-set",
					Type:      "cidr",
					Asset:     "live-cidr",
					Action:    "via",
					ExitGroup: "eu",
				},
			},
		},
	}
	require.NoError(t, bundle.Sign(cpPriv))

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/bundle":
			if r.URL.Query().Get("current_rev") == "1" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(bundle)
		case "/api/cp/sync/ack":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"current_rev":1}`))
		case "/api/cp/sync/route-sets/manifest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(manifest)
		case "/api/cp/sync/route-sets/files/live-cidr":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(assetGz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sb := m.syncBridge.Load()
	sb.httpClientOverride = func(string) *http.Client { return srv.Client() }

	cfgJSON := buildSyncConfigJSON(srv.URL, netID, "phone-rs-1", controlplane.EncodePublicKey(cpPub), t.TempDir(), qr, true, false, 0)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, cfgJSON))
	require.NoError(t, m.TriggerSyncNow(netID))

	// Wait for OnConfigSynced callback and check summary JSON includes route_sets, default_action, and exit_groups with empty [].
	select {
	case <-cb.syncedNotifyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnConfigSynced")
	}
	cb.mu.Lock()
	summaryStr := cb.syncedCalls[len(cb.syncedCalls)-1].summary
	cb.mu.Unlock()
	require.Contains(t, summaryStr, `"exits":[]`)
	require.Contains(t, summaryStr, `"default_action":"exit"`)
	require.Contains(t, summaryStr, `"live-set"`)

	// Wait briefly for TriggerAssetReconcile to download and reload live.cidr.
	require.Eventually(t, func() bool {
		var s mobileRouteSetStatusJSON
		if err := json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &s); err != nil {
			return false
		}
		return !s.PendingSync && s.ManifestRev == 1 && len(s.VerifiedAssets) == 1 && s.VerifiedAssets[0] == "live-cidr"
	}, 5*time.Second, 25*time.Millisecond)

	// Subsequent SeedSyncedRouteSets MUST be a no-op once a live rev has been applied.
	require.NoError(t, m.SeedSyncedRouteSets(netID, seedJSON))
	require.NoError(t, json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &st))
	require.Equal(t, "exit", st.DefaultAction)
	require.Len(t, st.RouteSets, 1)
	require.Equal(t, "live-set", st.RouteSets[0].Name)
}

func TestRouteSetBridge_LocalOverridesMergeAndPreservation(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, qr, _ := buildSyncTestCAAndPhoneQR(t, "phone-rs-2", time.Now().Add(30*24*time.Hour))

	const netID = "corp-overrides"
	cb := newSyncTestCallback()
	m := startRouteSetTestMultiNode(t, netID, qr, t.TempDir(), cb)
	defer func() { _ = m.Stop() }()

	// Disallow asset:-backed local overrides when CP sync is disabled/unconfigured.
	err = m.SetLocalRouteSetOverrides(netID, `[{"name":"user-asset","type":"cidr","asset":"bad-cidr","action":"direct"}]`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "asset-backed")

	// Allow path:-backed local override when CP sync is disabled.
	localCIDRPath := filepath.Join(t.TempDir(), "local-direct.cidr")
	require.NoError(t, os.WriteFile(localCIDRPath, []byte("198.51.100.0/24\n"), 0o600))
	localOverridePayload := map[string]any{
		"route_sets": []controlplane.RouteSetRef{
			{
				Name:   "local-direct",
				Type:   "cidr",
				Path:   localCIDRPath,
				Action: "direct",
			},
		},
	}
	localRaw, err := json.Marshal(localOverridePayload)
	require.NoError(t, err)
	require.NoError(t, m.SetLocalRouteSetOverrides(netID, string(localRaw)))

	var st mobileRouteSetStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &st))
	require.False(t, st.PendingSync)
	require.Len(t, st.RouteSets, 1)
	require.Equal(t, "local-direct", st.RouteSets[0].Name)

	// Incoming sync bundle must NOT clobber local overrides; duplicate name is overridden by local.
	bundle := &controlplane.SignedConfigBundle{
		Rev:       2,
		NetworkID: netID,
		NodeID:    "phone-rs-2",
		IssuedAt:  time.Now().UTC().Add(-time.Minute),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		Hot: controlplane.HotConfigPatch{
			DefaultAction: "direct",
			Exits:         []string{"10.100.0.20"},
			RouteSets: []controlplane.RouteSetRef{
				{
					Name:     "local-direct",
					Type:     "cidr",
					Path:     localCIDRPath,
					Action:   "drop",
					Optional: true,
				},
				{
					Name:     "synced-optional",
					Type:     "cidr",
					Asset:    "missing-cidr",
					Action:   "drop",
					Optional: true,
				},
			},
		},
	}
	require.NoError(t, bundle.Sign(cpPriv))

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/bundle":
			if r.URL.Query().Get("current_rev") == "2" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(bundle)
		case "/api/cp/sync/ack":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"current_rev":2}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sb := m.syncBridge.Load()
	sb.httpClientOverride = func(string) *http.Client { return srv.Client() }

	cfgJSON := buildSyncConfigJSON(srv.URL, netID, "phone-rs-2", controlplane.EncodePublicKey(cpPub), t.TempDir(), qr, true, false, 0)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, cfgJSON))
	require.NoError(t, m.TriggerSyncNow(netID))

	require.NoError(t, json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &st))
	require.Equal(t, "direct", st.DefaultAction)
	require.Len(t, st.RouteSets, 2)
	require.Equal(t, "local-direct", st.RouteSets[0].Name)
	require.Equal(t, "direct", st.RouteSets[0].Action) // local override kept, not replaced by synced "drop"
	require.Equal(t, "synced-optional", st.RouteSets[1].Name)

	// Disabling CP sync clears synced route sets while preserving non-asset: local overrides.
	require.NoError(t, m.ConfigureControlPlaneSync(netID, `{"enabled":false}`))
	require.NoError(t, json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &st))
	require.Len(t, st.RouteSets, 1)
	require.Equal(t, "local-direct", st.RouteSets[0].Name)
	require.Equal(t, "direct", st.RouteSets[0].Action)
}

func TestRouteSetBridge_OfflineVerifyOwnerAndReloadRouteSets(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, qr, _ := buildSyncTestCAAndPhoneQR(t, "phone-rs-3", time.Now().Add(30*24*time.Hour))

	const netID = "corp-offline"
	dataDir := t.TempDir()

	// Pre-seed offline RouteSetBlobStore before MultiNode starts.
	assetRaw := []byte("192.0.2.0/24\n")
	rawSum := sha256.Sum256(assetRaw)
	rawHex := hex.EncodeToString(rawSum[:])
	manifest, err := controlplane.SignRouteSetManifest(controlplane.RouteSetManifestPayload{
		NetworkID:   netID,
		ManifestRev: 7,
		GeneratedAt: time.Now().UTC().Add(-2 * time.Hour),
		ExpiresAt:   time.Now().UTC().Add(24 * time.Hour),
		Assets: []controlplane.RouteSetManifestAsset{
			{
				Name:      "offline-cidr",
				Type:      "cidr",
				SHA256:    rawHex,
				SizeBytes: int64(len(assetRaw)),
			},
		},
	}, cpPriv)
	require.NoError(t, err)

	bs, err := controlplane.NewRouteSetBlobStore(filepath.Join(dataDir, "route_sets"))
	require.NoError(t, err)
	_, err = bs.PutBlob(rawHex, assetRaw)
	require.NoError(t, err)
	require.NoError(t, bs.CommitOwnerManifest(netID, manifest, map[string]string{"offline-cidr": rawHex}))
	require.NoError(t, bs.Close())

	cb := newSyncTestCallback()
	m := startRouteSetTestMultiNode(t, netID, qr, dataDir, cb)
	defer func() { _ = m.Stop() }()

	// Seed cold-boot route_set referencing offline.cidr (before VerifyOfflineOwner runs).
	require.NoError(t, m.SeedSyncedRouteSets(netID, `{
		"default_action": "direct",
		"route_sets": [
			{"name": "offline-set", "type": "cidr", "asset": "offline-cidr", "action": "drop"}
		]
	}`))
	var st mobileRouteSetStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &st))
	require.True(t, st.PendingSync)

	// Start a server that returns 304 so no network bundle/asset sync replaces offline verification.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/bundle":
			w.WriteHeader(http.StatusNotModified)
		case "/api/cp/sync/ack":
			_, _ = w.Write([]byte(`{"ok":true,"current_rev":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sb := m.syncBridge.Load()
	sb.httpClientOverride = func(string) *http.Client { return srv.Client() }

	cfgJSON := buildSyncConfigJSON(srv.URL, netID, "phone-rs-3", controlplane.EncodePublicKey(cpPub), t.TempDir(), qr, true, false, 0)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, cfgJSON))

	// Synchronously after ConfigureControlPlaneSync, VerifyOfflineOwner + ReloadRouteSets resolved offline.cidr!
	require.NoError(t, json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &st))
	require.False(t, st.PendingSync)
	require.Empty(t, st.BlockingRouteSets)
	require.Equal(t, uint64(7), st.ManifestRev)
	require.Equal(t, []string{"offline-cidr"}, st.VerifiedAssets)
}

func TestRouteSetBridge_StreamHTTPClientCloneAndOwnerGC(t *testing.T) {
	// 1. Verify buildMobileStreamHTTPClient clones from httpClientOverride when meshClient == nil.
	baseTransport := &http.Transport{
		ResponseHeaderTimeout: 3 * time.Second,
		DisableCompression:    false,
	}
	baseClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: baseTransport,
	}
	streamClient := buildMobileStreamHTTPClient(nil, baseClient)
	require.Equal(t, time.Duration(0), streamClient.Timeout)
	clonedTr, ok := streamClient.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotSame(t, baseTransport, clonedTr)
	require.Equal(t, mobileSyncHTTPTimeout, clonedTr.ResponseHeaderTimeout)
	require.True(t, clonedTr.DisableCompression)
	require.Equal(t, 3*time.Second, baseTransport.ResponseHeaderTimeout)
	require.False(t, baseTransport.DisableCompression)

	// 2. Verify RemoveRouteSetOwner and PruneRouteSetOwners under -race.
	cpPub, cpPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, qr, _ := buildSyncTestCAAndPhoneQR(t, "phone-rs-4", time.Now().Add(30*24*time.Hour))

	const netID = "corp-gc"
	dataDir := t.TempDir()
	cb := newSyncTestCallback()
	m := startRouteSetTestMultiNode(t, netID, qr, dataDir, cb)
	defer func() { _ = m.Stop() }()

	// Seed another inactive owner in blobStore so PruneRouteSetOwners can remove it.
	rawAsset := []byte("203.0.113.1/32\n")
	sum := sha256.Sum256(rawAsset)
	shaHex := hex.EncodeToString(sum[:])
	_, err = m.blobStore.PutBlob(shaHex, rawAsset)
	require.NoError(t, err)
	mStale, err := controlplane.SignRouteSetManifest(controlplane.RouteSetManifestPayload{
		NetworkID:   "stale-owner",
		ManifestRev: 1,
		GeneratedAt: time.Now().UTC().Add(-time.Minute),
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
		Assets: []controlplane.RouteSetManifestAsset{
			{Name: "asset-a", Type: "cidr", SHA256: shaHex, SizeBytes: int64(len(rawAsset))},
		},
	}, cpPriv)
	require.NoError(t, err)
	require.NoError(t, m.blobStore.CommitOwnerManifest("stale-owner", mStale, map[string]string{"asset-a": shaHex}))

	// Configure active CP sync on netID as well.
	var polls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		polls.Add(1)
		switch r.URL.Path {
		case "/api/cp/sync/bundle":
			w.WriteHeader(http.StatusNotModified)
		case "/api/cp/sync/ack":
			_, _ = w.Write([]byte(`{"ok":true,"current_rev":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sb := m.syncBridge.Load()
	sb.httpClientOverride = func(string) *http.Client { return srv.Client() }
	cfgJSON := buildSyncConfigJSON(srv.URL, netID, "phone-rs-4", controlplane.EncodePublicKey(cpPub), t.TempDir(), qr, true, false, 0)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, cfgJSON))

	// Prune owners keeping only netID -> stale-owner JSON must be removed.
	require.NoError(t, m.PruneRouteSetOwners(`["`+netID+`"]`))
	_, err = os.Stat(filepath.Join(dataDir, "route_sets", "owners", "stale-owner.json"))
	require.True(t, os.IsNotExist(err))

	// Also verify that a non-running / cold-boot-seeded owner in routeStates without a runner gets pruned from routeStates by PruneRouteSetOwners.
	require.NoError(t, m.SeedSyncedRouteSets(netID, `{"route_sets":[{"name":"s1","type":"cidr","asset":"asset-a","action":"drop"}]}`))
	m.syncBridge.Load().routeMu.Lock()
	m.syncBridge.Load().routeStates["orphan-owner"] = &netRouteSetState{localDefaultAction: "direct"}
	m.syncBridge.Load().routeMu.Unlock()
	require.NoError(t, m.PruneRouteSetOwners(`["`+netID+`"]`))
	m.syncBridge.Load().routeMu.Lock()
	_, orphanExists := m.syncBridge.Load().routeStates["orphan-owner"]
	m.syncBridge.Load().routeMu.Unlock()
	require.False(t, orphanExists)

	// Commit owner manifest for netID, seed a route set, then RemoveRouteSetOwner(netID).
	mActive, err := controlplane.SignRouteSetManifest(controlplane.RouteSetManifestPayload{
		NetworkID:   netID,
		ManifestRev: 2,
		GeneratedAt: time.Now().UTC().Add(-time.Minute),
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
		Assets: []controlplane.RouteSetManifestAsset{
			{Name: "asset-a", Type: "cidr", SHA256: shaHex, SizeBytes: int64(len(rawAsset))},
		},
	}, cpPriv)
	require.NoError(t, err)
	require.NoError(t, m.blobStore.CommitOwnerManifest(netID, mActive, map[string]string{"asset-a": shaHex}))
	require.NoError(t, m.SeedSyncedRouteSets(netID, `{"route_sets":[{"name":"s1","type":"cidr","asset":"asset-a","action":"drop"}]}`))

	require.NoError(t, m.RemoveRouteSetOwner(netID))
	_, err = os.Stat(filepath.Join(dataDir, "route_sets", "owners", netID+".json"))
	require.True(t, os.IsNotExist(err))
	require.Error(t, m.TriggerSyncNow(netID)) // runner was stopped/removed

	var st mobileRouteSetStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetRouteSetStatusJSON(netID)), &st))
	require.Empty(t, st.RouteSets)
}
