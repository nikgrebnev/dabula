package controlplane

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

type testRouteSetAsset struct {
	meta RouteSetManifestAsset
	gz   []byte
	raw  []byte
}

func makeTestRouteSetAsset(t *testing.T, name, assetType string, raw []byte) testRouteSetAsset {
	t.Helper()
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, err := gw.Write(raw)
	require.NoError(t, err)
	require.NoError(t, gw.Close())

	gzBytes := gzBuf.Bytes()
	rawSum := sha256.Sum256(raw)
	gzSum := sha256.Sum256(gzBytes)

	return testRouteSetAsset{
		meta: RouteSetManifestAsset{
			Name:      name,
			Type:      assetType,
			SHA256:    hex.EncodeToString(rawSum[:]),
			SHA256Gz:  hex.EncodeToString(gzSum[:]),
			SizeBytes: int64(len(raw)),
			GzBytes:   int64(len(gzBytes)),
		},
		gz:  gzBytes,
		raw: raw,
	}
}

func signTestManifest(t *testing.T, priv ed25519.PrivateKey, networkID string, rev uint64, expiresAt time.Time, assets ...RouteSetManifestAsset) *SignedRouteSetManifest {
	t.Helper()
	m, err := SignRouteSetManifest(RouteSetManifestPayload{
		NetworkID:   networkID,
		ManifestRev: rev,
		GeneratedAt: time.Now().UTC(),
		ExpiresAt:   expiresAt.UTC(),
		Assets:      assets,
	}, priv)
	require.NoError(t, err)
	return m
}

func TestSyncAgentReconcileRouteSets_SelectiveDownloadAndETag304(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	smallAsset := makeTestRouteSetAsset(t, "ru-cidr", "cidr", []byte("1.1.1.0/24\n8.8.8.0/24\n"))
	extraAsset := makeTestRouteSetAsset(t, "eu-cidr", "cidr", []byte("9.9.9.0/24\n"))
	hugeUnreferenced := RouteSetManifestAsset{
		Name:      "huge-unused",
		Type:      "mmdb",
		SHA256:    hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32)),
		SHA256Gz:  hex.EncodeToString(bytes.Repeat([]byte{0xcd}, 32)),
		SizeBytes: 70 << 20,
		GzBytes:   35 << 20,
	}

	manifest := signTestManifest(t, priv, "net-1", 3, time.Now().UTC().Add(24*time.Hour),
		smallAsset.meta, extraAsset.meta, hugeUnreferenced)
	manifestBytes, err := json.Marshal(manifest)
	require.NoError(t, err)

	var (
		mu             sync.Mutex
		downloadedURLs []string
		manifestHits   int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/route-sets/manifest":
			mu.Lock()
			manifestHits++
			mu.Unlock()
			if r.Header.Get("If-None-Match") == `"rev-3"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"rev-3"`)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(manifestBytes)
		case "/api/cp/sync/route-sets/files/ru-cidr":
			mu.Lock()
			downloadedURLs = append(downloadedURLs, r.URL.Path)
			mu.Unlock()
			_, _ = w.Write(smallAsset.gz)
		case "/api/cp/sync/route-sets/files/eu-cidr":
			mu.Lock()
			downloadedURLs = append(downloadedURLs, r.URL.Path)
			mu.Unlock()
			_, _ = w.Write(extraAsset.gz)
		case "/api/cp/sync/route-sets/files/huge-unused":
			mu.Lock()
			downloadedURLs = append(downloadedURLs, r.URL.Path)
			mu.Unlock()
			http.Error(w, "should never download unreferenced 70MiB asset", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store, err := NewRouteSetBlobStore(filepath.Join(t.TempDir(), "route_sets"))
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	var refMu sync.Mutex
	referenced := []string{"ru-cidr", "ru-cidr"}
	var updatedCount atomic.Int32

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = srv.URL
	cfg.NetworkID = "net-1"
	cfg.NodeID = "node-a"
	cfg.ControlPlanePubKey = pub
	cfg.StateDir = t.TempDir()
	cfg.BlobStore = store
	cfg.OwnerID = "node-a"
	cfg.ReferencedAssets = func() []string {
		refMu.Lock()
		defer refMu.Unlock()
		return append([]string(nil), referenced...)
	}
	var agent *SyncAgent
	cfg.OnAssetsUpdated = func() {
		// assetOpMu must not be held when OnAssetsUpdated fires.
		if assert.True(t, agent.assetOpMu.TryLock(), "OnAssetsUpdated invoked while assetOpMu held") {
			agent.assetOpMu.Unlock()
		}
		updatedCount.Add(1)
	}

	var errAgent error
	agent, errAgent = NewSyncAgent(cfg)
	require.NoError(t, errAgent)
	defer func() { _ = agent.Close() }()

	require.NoError(t, agent.ReconcileRouteSetsOnce(context.Background()))
	assert.Equal(t, int32(1), updatedCount.Load())

	resolvedPath, ok := store.Resolve("node-a", "ru-cidr")
	require.True(t, ok)
	gotBytes, err := os.ReadFile(resolvedPath)
	require.NoError(t, err)
	assert.Equal(t, smallAsset.raw, gotBytes)

	_, unusedOK := store.Resolve("node-a", "huge-unused")
	assert.False(t, unusedOK)

	mu.Lock()
	assert.Equal(t, []string{"/api/cp/sync/route-sets/files/ru-cidr"}, downloadedURLs)
	mu.Unlock()

	st := agent.RouteSetSyncStatus()
	assert.Equal(t, uint64(3), st.ManifestRev)
	assert.False(t, st.Stale)
	assert.Empty(t, st.LastError)
	assert.Equal(t, []string{"ru-cidr"}, st.VerifiedAssets)
	assert.False(t, st.LastSyncAt.IsZero())

	// On 304 Not Modified, if a newly-referenced asset appears locally, it is downloaded
	// from the cached verified manifest without redownloading already-cached assets.
	refMu.Lock()
	referenced = []string{"ru-cidr", "eu-cidr"}
	refMu.Unlock()

	require.NoError(t, agent.ReconcileRouteSetsOnce(context.Background()))
	assert.Equal(t, int32(2), updatedCount.Load())

	euPath, ok := store.Resolve("node-a", "eu-cidr")
	require.True(t, ok)
	gotEU, err := os.ReadFile(euPath)
	require.NoError(t, err)
	assert.Equal(t, extraAsset.raw, gotEU)

	mu.Lock()
	assert.Equal(t, []string{
		"/api/cp/sync/route-sets/files/ru-cidr",
		"/api/cp/sync/route-sets/files/eu-cidr",
	}, downloadedURLs)
	assert.Equal(t, 2, manifestHits)
	mu.Unlock()

	st = agent.RouteSetSyncStatus()
	assert.Equal(t, []string{"eu-cidr", "ru-cidr"}, st.VerifiedAssets)
}

func TestSyncAgentReconcileRouteSets_AntiReplay(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	asset := makeTestRouteSetAsset(t, "ru-cidr", "cidr", []byte("1.1.1.0/24\n"))
	now := time.Now().UTC()

	mRev5 := signTestManifest(t, priv, "net-1", 5, now.Add(24*time.Hour), asset.meta)
	mRev4 := signTestManifest(t, priv, "net-1", 4, now.Add(48*time.Hour), asset.meta)
	mRev5Modified := signTestManifest(t, priv, "net-1", 5, now.Add(2*time.Hour), asset.meta)

	var currentManifest atomic.Pointer[SignedRouteSetManifest]
	currentManifest.Store(mRev5)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/route-sets/manifest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(currentManifest.Load())
		case "/api/cp/sync/route-sets/files/ru-cidr":
			_, _ = w.Write(asset.gz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store, err := NewRouteSetBlobStore(filepath.Join(t.TempDir(), "route_sets"))
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = srv.URL
	cfg.NetworkID = "net-1"
	cfg.NodeID = "node-a"
	cfg.ControlPlanePubKey = pub
	cfg.StateDir = t.TempDir()
	cfg.BlobStore = store
	cfg.ReferencedAssets = func() []string { return []string{"ru-cidr"} }

	agent, err := NewSyncAgent(cfg)
	require.NoError(t, err)
	defer func() { _ = agent.Close() }()

	require.NoError(t, agent.ReconcileRouteSetsOnce(context.Background()))

	// Reject rev < localRev.
	currentManifest.Store(mRev4)
	err = agent.ReconcileRouteSetsOnce(context.Background())
	require.Error(t, err)
	require.ErrorContains(t, err, "anti-replay")

	// Reject same rev with modified payload (expires_at downgrade).
	currentManifest.Store(mRev5Modified)
	err = agent.ReconcileRouteSetsOnce(context.Background())
	require.Error(t, err)
	require.ErrorContains(t, err, "anti-replay")

	// Allow identical payload on same rev.
	currentManifest.Store(mRev5)
	require.NoError(t, agent.ReconcileRouteSetsOnce(context.Background()))
}

func TestSyncAgentReconcileRouteSets_CorruptGzPreservesExistingPins(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	goodAsset := makeTestRouteSetAsset(t, "ru-cidr", "cidr", []byte("1.1.1.0/24\n"))
	badAsset := makeTestRouteSetAsset(t, "bad-cidr", "cidr", []byte("2.2.2.0/24\n"))

	m1 := signTestManifest(t, priv, "net-1", 1, time.Now().UTC().Add(24*time.Hour), goodAsset.meta)
	m2 := signTestManifest(t, priv, "net-1", 2, time.Now().UTC().Add(24*time.Hour), goodAsset.meta, badAsset.meta)

	var currentManifest atomic.Pointer[SignedRouteSetManifest]
	currentManifest.Store(m1)

	var sendCorrupt atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/route-sets/manifest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(currentManifest.Load())
		case "/api/cp/sync/route-sets/files/ru-cidr":
			_, _ = w.Write(goodAsset.gz)
		case "/api/cp/sync/route-sets/files/bad-cidr":
			if sendCorrupt.Load() {
				_, _ = w.Write([]byte("not-valid-gzip-or-matching-hash"))
				return
			}
			_, _ = w.Write(badAsset.gz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store, err := NewRouteSetBlobStore(filepath.Join(t.TempDir(), "route_sets"))
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	var refMu sync.Mutex
	referenced := []string{"ru-cidr"}
	var updatedCount atomic.Int32

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = srv.URL
	cfg.NetworkID = "net-1"
	cfg.NodeID = "node-a"
	cfg.ControlPlanePubKey = pub
	cfg.StateDir = t.TempDir()
	cfg.BlobStore = store
	cfg.ReferencedAssets = func() []string {
		refMu.Lock()
		defer refMu.Unlock()
		return append([]string(nil), referenced...)
	}
	var agent *SyncAgent
	cfg.OnAssetsUpdated = func() {
		// assetOpMu must not be held when OnAssetsUpdated fires.
		if assert.True(t, agent.assetOpMu.TryLock(), "OnAssetsUpdated invoked while assetOpMu held") {
			agent.assetOpMu.Unlock()
		}
		updatedCount.Add(1)
	}

	var errAgent error
	agent, errAgent = NewSyncAgent(cfg)
	require.NoError(t, errAgent)
	defer func() { _ = agent.Close() }()

	require.NoError(t, agent.ReconcileRouteSetsOnce(context.Background()))
	assert.Equal(t, int32(1), updatedCount.Load())

	// Now m2 adds bad-cidr which serves corrupt bytes -> reconcile must fail without
	// poisoning existing ru-cidr pin or bumping manifest rev.
	sendCorrupt.Store(true)
	currentManifest.Store(m2)
	refMu.Lock()
	referenced = []string{"ru-cidr", "bad-cidr"}
	refMu.Unlock()

	err = agent.ReconcileRouteSetsOnce(context.Background())
	require.Error(t, err)
	assert.Equal(t, int32(1), updatedCount.Load())

	p, ok := store.Resolve("node-a", "ru-cidr")
	require.True(t, ok)
	got, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, goodAsset.raw, got)

	_, badOK := store.Resolve("node-a", "bad-cidr")
	assert.False(t, badOK)

	lm, pins, err := store.LoadOwnerManifest("node-a")
	require.NoError(t, err)
	pl, _, err := VerifyRouteSetManifest(lm, pub, "net-1", time.Now().UTC(), false)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), pl.ManifestRev)
	assert.Equal(t, map[string]string{"ru-cidr": goodAsset.meta.SHA256}, pins)
}

func TestSyncAgentPollOnceDecoupledFromAssetDownload(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	asset := makeTestRouteSetAsset(t, "ru-cidr", "cidr", []byte("1.1.1.0/24\n"))
	manifest := signTestManifest(t, priv, "net-1", 1, time.Now().UTC().Add(24*time.Hour), asset.meta)

	assetStarted := make(chan struct{})
	releaseAsset := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/bundle":
			w.WriteHeader(http.StatusNotModified)
		case "/api/cp/sync/ack":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"current_rev":0}`))
		case "/api/cp/sync/route-sets/manifest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(manifest)
		case "/api/cp/sync/route-sets/files/ru-cidr":
			close(assetStarted)
			select {
			case <-releaseAsset:
			case <-r.Context().Done():
				return
			}
			http.Error(w, "upstream slow failure", http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store, err := NewRouteSetBlobStore(filepath.Join(t.TempDir(), "route_sets"))
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = srv.URL
	cfg.NetworkID = "net-1"
	cfg.NodeID = "node-a"
	cfg.ControlPlanePubKey = pub
	cfg.StateDir = t.TempDir()
	cfg.BlobStore = store
	cfg.ReferencedAssets = func() []string { return []string{"ru-cidr"} }

	agent, err := NewSyncAgent(cfg)
	require.NoError(t, err)
	defer func() { _ = agent.Close() }()

	reconcileErrCh := make(chan error, 1)
	go func() {
		reconcileErrCh <- agent.ReconcileRouteSetsOnce(context.Background())
	}()

	<-assetStarted

	// PollOnce must complete immediately without blocking on the stalled asset download,
	// and asset download failure must never poison FailedRev.
	pollCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := agent.PollOnce(pollCtx)
	require.NoError(t, err)
	assert.Equal(t, SyncActionNoChange, res.Action)
	assert.Equal(t, uint64(0), agent.Status().FailedRev)

	close(releaseAsset)
	reconcileErr := <-reconcileErrCh
	require.Error(t, reconcileErr)
	assert.Equal(t, uint64(0), agent.Status().FailedRev)
}

func TestSyncAgentStartTriggerAssetReconcileStopNoLeak(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	asset := makeTestRouteSetAsset(t, "ru-cidr", "cidr", []byte("1.1.1.0/24\n"))
	manifest := signTestManifest(t, priv, "net-1", 1, time.Now().UTC().Add(24*time.Hour), asset.meta)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/bundle":
			w.WriteHeader(http.StatusNotModified)
		case "/api/cp/sync/ack":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"current_rev":0}`))
		case "/api/cp/sync/route-sets/manifest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(manifest)
		case "/api/cp/sync/route-sets/files/ru-cidr":
			_, _ = w.Write(asset.gz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store, err := NewRouteSetBlobStore(filepath.Join(t.TempDir(), "route_sets"))
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	updatedCh := make(chan struct{}, 4)

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = srv.URL
	cfg.NetworkID = "net-1"
	cfg.NodeID = "node-a"
	cfg.ControlPlanePubKey = pub
	cfg.StateDir = t.TempDir()
	cfg.PollInterval = time.Hour
	cfg.AssetReconcileInterval = time.Hour
	cfg.BlobStore = store
	cfg.ReferencedAssets = func() []string { return []string{"ru-cidr"} }
	cfg.OnAssetsUpdated = func() {
		select {
		case updatedCh <- struct{}{}:
		default:
		}
	}

	agent, err := NewSyncAgent(cfg)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, agent.Start(ctx))
	agent.TriggerAssetReconcile()

	select {
	case <-updatedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for background asset reconcile callback")
	}

	agent.Stop()

	p, ok := store.Resolve("node-a", "ru-cidr")
	require.True(t, ok)
	got, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, asset.raw, got)
}
