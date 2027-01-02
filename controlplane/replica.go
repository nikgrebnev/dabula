package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	replicaSnapshotSignDomain        = "dabula-replica-snapshot-v1\n"
	replicaSnapshotFileName          = "replica_snapshot.json"
	defaultReplicaPollInterval       = 15 * time.Second
	maxReplicaSnapshotBytes    int64 = 16 << 20
	maxReplicaAssetGzBytes     int64 = 64 << 20
	maxReplicaBinaryBytes      int64 = 128 << 20
)

// ReplicaSnapshot is an Ed25519-signed point-in-time replication package produced by the
// primary control plane so mirror lighthouses can serve verified pre-signed per-node bundles,
// route-set manifests, and binary checksums without possessing the primary signing private key.
type ReplicaSnapshot struct {
	Rev              uint64                         `json:"rev"`
	TopologyYAML     string                         `json:"topology_yaml"`
	Bundles          map[string]*SignedConfigBundle `json:"bundles"`
	RouteSetManifest *SignedRouteSetManifest        `json:"route_set_manifest,omitempty"`
	BinarySHA256SUMS string                         `json:"binary_sha256sums,omitempty"`
	SignedAt         time.Time                      `json:"signed_at"`
	Signature        []byte                         `json:"signature,omitempty"`
}

// CanonicalPayload produces the deterministic, domain-separated bytes signed by Ed25519.
func (s *ReplicaSnapshot) CanonicalPayload() ([]byte, error) {
	if s == nil {
		return nil, errors.New("replica snapshot is nil")
	}
	unsigned := *s
	unsigned.Signature = nil
	if !unsigned.SignedAt.IsZero() {
		unsigned.SignedAt = unsigned.SignedAt.UTC()
	} else {
		unsigned.SignedAt = time.Time{}
	}

	var buf bytes.Buffer
	buf.WriteString(replicaSnapshotSignDomain)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(unsigned); err != nil {
		return nil, fmt.Errorf("marshal canonical replica snapshot: %w", err)
	}
	raw := buf.Bytes()
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	return raw, nil
}

// Sign computes and attaches an Ed25519 signature over the snapshot's canonical payload.
func (s *ReplicaSnapshot) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return ErrInvalidPrivateKey
	}
	payload, err := s.CanonicalPayload()
	if err != nil {
		return err
	}
	s.Signature = ed25519.Sign(priv, payload)
	return nil
}

// Verify checks the Ed25519 signature against any trusted public key in keys.
func (s *ReplicaSnapshot) Verify(keys []ed25519.PublicKey) error {
	if s == nil {
		return errors.New("replica snapshot is nil")
	}
	if len(keys) == 0 {
		return ErrInvalidPublicKey
	}
	for _, pub := range keys {
		if len(pub) != ed25519.PublicKeySize {
			return ErrInvalidPublicKey
		}
	}
	if len(s.Signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	payload, err := s.CanonicalPayload()
	if err != nil {
		return err
	}
	for _, pub := range keys {
		if ed25519.Verify(pub, payload, s.Signature) {
			return nil
		}
	}
	return ErrInvalidSignature
}

type replicaManager struct {
	server       *Server
	role         string
	primaryURL   string
	peers        []string
	trustedKeys  []ed25519.PublicKey
	pollInterval time.Duration
	snapshotPath string
	httpClient   *http.Client

	notifyCh chan struct{}
	syncMu   sync.Mutex
	buildMu  sync.Mutex

	mu          sync.RWMutex
	snapshot    *ReplicaSnapshot
	bundles     map[string]*SignedConfigBundle
	rev         uint64
	manifestRev uint64
	binSHA      string
	lastSyncAt  time.Time
	lastSyncErr string

	loopMu     sync.Mutex
	started    bool
	closed     bool
	cancel     context.CancelFunc
	doneCh     chan struct{}
	baseCtx    context.Context
	baseCancel context.CancelFunc
	asyncWG    sync.WaitGroup
}

func newReplicaManager(s *Server, cfg ServerConfig) (*replicaManager, error) {
	role := strings.ToLower(strings.TrimSpace(cfg.Role))
	if role == "" {
		role = "primary"
	}
	if role != "primary" && role != "mirror" {
		return nil, fmt.Errorf("invalid server role %q (must be \"primary\" or \"mirror\")", cfg.Role)
	}

	primaryURL := strings.TrimRight(strings.TrimSpace(cfg.PrimaryURL), "/")
	if primaryURL != "" {
		if _, err := validatePeerHTTPURL(primaryURL); err != nil {
			return nil, fmt.Errorf("invalid PrimaryURL %q: %w", cfg.PrimaryURL, err)
		}
	}

	peers := make([]string, 0, len(cfg.Peers))
	for _, raw := range cfg.Peers {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" {
			continue
		}
		if _, err := validatePeerHTTPURL(u); err != nil {
			return nil, fmt.Errorf("invalid peer URL %q: %w", raw, err)
		}
		if !slices.Contains(peers, u) {
			peers = append(peers, u)
		}
	}

	trustedKeys := make([]ed25519.PublicKey, 0, len(cfg.TrustedPublicKeys))
	for _, k := range cfg.TrustedPublicKeys {
		if len(k) != ed25519.PublicKeySize {
			return nil, ErrInvalidPublicKey
		}
		trustedKeys = append(trustedKeys, slices.Clone(k))
	}

	pollInterval := cfg.ReplicaPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultReplicaPollInterval
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	snapshotPath := filepath.Join(filepath.Dir(cfg.Store.TopologyPath()), replicaSnapshotFileName)
	rm := &replicaManager{
		server:       s,
		role:         role,
		primaryURL:   primaryURL,
		peers:        peers,
		trustedKeys:  trustedKeys,
		pollInterval: pollInterval,
		snapshotPath: snapshotPath,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
				TLSHandshakeTimeout:   5 * time.Second,
				ResponseHeaderTimeout: 5 * time.Second,
				IdleConnTimeout:       5 * time.Second,
			},
		},
		notifyCh:   make(chan struct{}, 1),
		bundles:    make(map[string]*SignedConfigBundle),
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
	}
	return rm, nil
}

func validatePeerHTTPURL(raw string) (*url.URL, error) {
	if strings.ContainsAny(raw, "\r\n\x00 \t") {
		return nil, errors.New("URL contains invalid whitespace or control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q (expected http or https)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("host is required")
	}
	return u, nil
}

func (rm *replicaManager) initFromDisk() error {
	if rm.role == "primary" {
		topo, rawBytes, err := rm.server.store.LoadWithRaw()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		// Try loading existing verified snapshot if it matches current topology rev & manifest.
		if rawSnap, readErr := os.ReadFile(rm.snapshotPath); readErr == nil {
			var snap ReplicaSnapshot
			if json.Unmarshal(rawSnap, &snap) == nil && snap.Rev == topo.Rev && snap.TopologyYAML == string(rawBytes) {
				if snap.Verify([]ed25519.PublicKey{rm.server.pubKey}) == nil {
					rm.storeSnapshotInMemory(&snap)
					return nil
				}
			}
		}
		return rm.rebuildPrimarySnapshot(topo, rawBytes)
	}

	// Mirror mode: load and verify persisted snapshot if present.
	rawSnap, err := os.ReadFile(rm.snapshotPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", rm.snapshotPath, err)
	}
	var snap ReplicaSnapshot
	if err := json.Unmarshal(rawSnap, &snap); err != nil {
		return nil
	}
	keys := rm.effectiveTrustedKeys(nil)
	if len(keys) == 0 {
		return nil
	}
	if _, err := rm.verifySnapshot(&snap, keys, 0, rm.server.now().UTC()); err != nil {
		return nil
	}
	rm.storeSnapshotInMemory(&snap)
	return nil
}

func (rm *replicaManager) effectiveTrustedKeys(topo *Topology) []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, 0, len(rm.trustedKeys)+2)
	seen := make(map[string]struct{})
	addKey := func(k ed25519.PublicKey) {
		if len(k) != ed25519.PublicKeySize {
			return
		}
		s := string(k)
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		keys = append(keys, slices.Clone(k))
	}

	for _, k := range rm.trustedKeys {
		addKey(k)
	}
	if topo == nil && rm.server.store != nil {
		if loaded, err := rm.server.store.Load(); err == nil {
			topo = loaded
		}
	}
	if topo != nil && topo.Network.ControlPlane != nil {
		for _, enc := range topo.Network.ControlPlane.EffectivePublicKeys() {
			if k, err := DecodePublicKey(enc); err == nil {
				addKey(k)
			}
		}
	}
	return keys
}

func (rm *replicaManager) rebuildPrimarySnapshot(_ *Topology, _ []byte) error {
	if rm.role != "primary" {
		return nil
	}
	rm.buildMu.Lock()
	defer rm.buildMu.Unlock()

	topo, rawBytes, err := rm.server.store.LoadWithRaw()
	if err != nil {
		return err
	}
	now := rm.server.now().UTC()
	co := rm.server.compileOpts
	co.SigningKey = rm.server.signingKey
	if co.IssuedAt.IsZero() {
		co.IssuedAt = now
	}
	compiled, err := CompileAll(topo, co)
	if err != nil {
		return fmt.Errorf("compile snapshot bundles: %w", err)
	}
	bundles := make(map[string]*SignedConfigBundle, len(compiled))
	for id, cn := range compiled {
		if cn != nil && cn.Bundle != nil {
			bundles[id] = cn.Bundle
		}
	}

	var manifest *SignedRouteSetManifest
	if rm.server.routeSetMirror != nil {
		if m, ok := rm.server.routeSetMirror.SignedManifest(); ok {
			manifest = m
		}
	}
	var binSums string
	if rm.server.binaryMirror != nil {
		binSums = rm.server.binaryMirror.LocalSHA256SUMS()
	}

	snap := &ReplicaSnapshot{
		Rev:              topo.Rev,
		TopologyYAML:     string(rawBytes),
		Bundles:          bundles,
		RouteSetManifest: manifest,
		BinarySHA256SUMS: binSums,
		SignedAt:         now,
	}
	if err := snap.Sign(rm.server.signingKey); err != nil {
		return fmt.Errorf("sign replica snapshot: %w", err)
	}

	snapBytes, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal replica snapshot: %w", err)
	}
	if err := atomicWriteFile(rm.snapshotPath, snapBytes, 0600); err != nil {
		return fmt.Errorf("persist replica snapshot: %w", err)
	}
	rm.storeSnapshotInMemory(snap)
	return nil
}

func (rm *replicaManager) currentPrimarySnapshot() (*ReplicaSnapshot, error) {
	if rm.role != "primary" {
		return nil, errors.New("not primary")
	}
	topo, rawBytes, err := rm.server.store.LoadWithRaw()
	if err != nil {
		return nil, err
	}

	var curManifestRev uint64
	if rm.server.routeSetMirror != nil {
		curManifestRev = rm.server.routeSetMirror.Status().ManifestRev
	}
	var curBinSHA string
	if rm.server.binaryMirror != nil {
		curBinSHA = sha256HexString(rm.server.binaryMirror.LocalSHA256SUMS())
	}

	rm.mu.RLock()
	snap := rm.snapshot
	snapRev := rm.rev
	snapManifestRev := rm.manifestRev
	snapBinSHA := rm.binSHA
	rm.mu.RUnlock()

	if snap == nil || snapRev != topo.Rev || snapManifestRev != curManifestRev || snapBinSHA != curBinSHA || snap.TopologyYAML != string(rawBytes) {
		if err := rm.rebuildPrimarySnapshot(topo, rawBytes); err != nil {
			return nil, err
		}
		rm.mu.RLock()
		snap = rm.snapshot
		rm.mu.RUnlock()
	}
	return snap, nil
}

func (rm *replicaManager) storeSnapshotInMemory(snap *ReplicaSnapshot) {
	if snap == nil {
		return
	}
	bundlesCopy := make(map[string]*SignedConfigBundle, len(snap.Bundles))
	for k, v := range snap.Bundles {
		if v != nil {
			cp := *v
			bundlesCopy[k] = &cp
		}
	}
	var manifestRev uint64
	if snap.RouteSetManifest != nil {
		var p RouteSetManifestPayload
		if json.Unmarshal(snap.RouteSetManifest.Payload, &p) == nil {
			manifestRev = p.ManifestRev
		}
	}
	binSHA := sha256HexString(snap.BinarySHA256SUMS)

	rm.mu.Lock()
	rm.snapshot = snap
	rm.bundles = bundlesCopy
	rm.rev = snap.Rev
	rm.manifestRev = manifestRev
	rm.binSHA = binSHA
	rm.mu.Unlock()
}

func (rm *replicaManager) cachedBundle(nodeID string, rev uint64) (*SignedConfigBundle, bool) {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	if rm.rev != rev {
		return nil, false
	}
	b, ok := rm.bundles[nodeID]
	if !ok || b == nil || b.Rev != rev {
		return nil, false
	}
	cp := *b
	return &cp, true
}

func (rm *replicaManager) stateMeta() (rev, manifestRev uint64, binSHA string) {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	return rm.rev, rm.manifestRev, rm.binSHA
}

func (rm *replicaManager) Start(ctx context.Context) {
	if rm.role != "mirror" || rm.primaryURL == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rm.loopMu.Lock()
	if rm.started || rm.closed {
		rm.loopMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(rm.baseCtx, cancel)
	doneCh := make(chan struct{})
	rm.started = true
	rm.cancel = func() {
		stopAfter()
		cancel()
	}
	rm.doneCh = doneCh
	rm.loopMu.Unlock()

	go rm.runMirrorLoop(runCtx, doneCh)
}

func (rm *replicaManager) Close() {
	if rm == nil {
		return
	}
	rm.loopMu.Lock()
	rm.closed = true
	baseCancel := rm.baseCancel
	rm.loopMu.Unlock()

	if baseCancel != nil {
		baseCancel()
	}
	rm.Stop()
	if rm.httpClient != nil {
		rm.httpClient.CloseIdleConnections()
	}
	rm.asyncWG.Wait()
}

func (rm *replicaManager) Stop() {
	rm.loopMu.Lock()
	if !rm.started {
		rm.loopMu.Unlock()
		return
	}
	cancel := rm.cancel
	doneCh := rm.doneCh
	rm.loopMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneCh != nil {
		<-doneCh
	}

	rm.loopMu.Lock()
	rm.started = false
	rm.cancel = nil
	rm.doneCh = nil
	rm.loopMu.Unlock()
}

func (rm *replicaManager) TriggerSync() {
	if rm == nil {
		return
	}
	select {
	case rm.notifyCh <- struct{}{}:
	default:
	}
}

func (rm *replicaManager) runMirrorLoop(ctx context.Context, doneCh chan struct{}) {
	defer close(doneCh)

	_ = rm.SyncOnce(ctx)

	ticker := time.NewTicker(rm.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-rm.notifyCh:
			_ = rm.SyncOnce(ctx)
		case <-ticker.C:
			_ = rm.SyncOnce(ctx)
		}
	}
}

// SyncOnce pulls the latest signed ReplicaSnapshot from PrimaryURL (if newer),
// verifies all Ed25519 signatures against TrustedPublicKeys, mirrors route-set
// and binary assets, saves topology.yaml, and caches pre-signed bundles.
func (rm *replicaManager) SyncOnce(ctx context.Context) error {
	if rm.role != "mirror" {
		return nil
	}
	if rm.primaryURL == "" {
		return errors.New("primary URL is not configured")
	}

	rm.syncMu.Lock()
	defer rm.syncMu.Unlock()

	curRev, curManifestRev, curBinSHA := rm.stateMeta()
	if curRev == 0 {
		if topo, err := rm.server.store.Load(); err == nil && topo.Rev > 0 {
			curRev = topo.Rev
		}
	}

	u := fmt.Sprintf("%s/api/cp/replica/snapshot?since_rev=%d&since_manifest_rev=%d&since_bin_sha=%s",
		rm.primaryURL, curRev, curManifestRev, url.QueryEscape(curBinSHA))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		rm.recordSyncResult(err)
		return err
	}
	resp, err := rm.httpClient.Do(req)
	if err != nil {
		rm.recordSyncResult(err)
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		rm.recordSyncResult(nil)
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		syncErr := fmt.Errorf("primary snapshot returned HTTP %d", resp.StatusCode)
		rm.recordSyncResult(syncErr)
		return syncErr
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplicaSnapshotBytes+1))
	if err != nil {
		rm.recordSyncResult(err)
		return err
	}
	if int64(len(body)) > maxReplicaSnapshotBytes {
		syncErr := errors.New("replica snapshot exceeds maximum allowed size")
		rm.recordSyncResult(syncErr)
		return syncErr
	}

	var snap ReplicaSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		syncErr := fmt.Errorf("decode replica snapshot: %w", err)
		rm.recordSyncResult(syncErr)
		return syncErr
	}

	now := rm.server.now().UTC()
	keys := rm.effectiveTrustedKeys(nil)
	topo, err := rm.verifySnapshot(&snap, keys, curRev, now)
	if err != nil {
		rm.recordSyncResult(err)
		return err
	}
	// Re-check with keys possibly augmented by validated topology? No: NEVER trust keys
	// from an unverified snapshot! verifySnapshot already checked keys from config/existing store.

	// Mirror route-set assets & manifest before saving snapshot state.
	if snap.RouteSetManifest != nil && rm.server.routeSetMirror != nil {
		if err := rm.mirrorRouteSets(ctx, &snap, keys, topo.Network.Name, now); err != nil {
			rm.recordSyncResult(err)
			return err
		}
	}

	// Mirror any updated release binaries verified against signed BinarySHA256SUMS.
	if rm.server.binaryMirror != nil && strings.TrimSpace(snap.BinarySHA256SUMS) != "" {
		if err := rm.mirrorBinaries(ctx, snap.BinarySHA256SUMS); err != nil {
			rm.recordSyncResult(err)
			return err
		}
	}

	if _, err := rm.server.store.SaveReplicated([]byte(snap.TopologyYAML)); err != nil {
		rm.recordSyncResult(err)
		return err
	}
	rm.server.pruneFleet(topo)

	snapBytes, err := json.Marshal(&snap)
	if err != nil {
		rm.recordSyncResult(err)
		return err
	}
	if err := atomicWriteFile(rm.snapshotPath, snapBytes, 0600); err != nil {
		rm.recordSyncResult(err)
		return err
	}
	rm.storeSnapshotInMemory(&snap)
	rm.recordSyncResult(nil)
	return nil
}

func (rm *replicaManager) verifySnapshot(
	snap *ReplicaSnapshot,
	keys []ed25519.PublicKey,
	currentRev uint64,
	now time.Time,
) (*Topology, error) {
	if len(keys) == 0 {
		return nil, ErrInvalidPublicKey
	}
	if err := snap.Verify(keys); err != nil {
		return nil, fmt.Errorf("verify replica snapshot: %w", err)
	}
	if snap.Rev == 0 {
		return nil, errors.New("replica snapshot rev must be > 0")
	}
	if snap.Rev < currentRev {
		return nil, fmt.Errorf("%w: snapshot rev %d < current rev %d", ErrBundleStaleRev, snap.Rev, currentRev)
	}

	topo, err := ParseTopology([]byte(snap.TopologyYAML))
	if err != nil {
		return nil, fmt.Errorf("parse snapshot topology: %w", err)
	}
	if topo.Rev != snap.Rev {
		return nil, fmt.Errorf("snapshot rev %d does not match topology rev %d", snap.Rev, topo.Rev)
	}
	if err := topo.Validate(); err != nil {
		return nil, fmt.Errorf("validate snapshot topology: %w", err)
	}

	for nodeID, bundle := range snap.Bundles {
		if bundle == nil {
			return nil, fmt.Errorf("snapshot contains nil bundle for node %q", nodeID)
		}
		if bundle.NodeID != nodeID {
			return nil, fmt.Errorf("snapshot bundle key %q does not match bundle node_id %q", nodeID, bundle.NodeID)
		}
		if bundle.NetworkID != topo.Network.Name {
			return nil, fmt.Errorf("%w: bundle for %q has network %q, want %q", ErrBundleWrongNetwork, nodeID, bundle.NetworkID, topo.Network.Name)
		}
		if bundle.Rev != snap.Rev {
			return nil, fmt.Errorf("bundle for %q rev %d != snapshot rev %d", nodeID, bundle.Rev, snap.Rev)
		}
		if err := bundle.VerifyWithKeysAt(keys, now); err != nil {
			return nil, fmt.Errorf("verify bundle for %q: %w", nodeID, err)
		}
	}

	for _, n := range topo.ActiveNodes() {
		if _, ok := snap.Bundles[n.ID]; !ok {
			return nil, fmt.Errorf("snapshot missing pre-signed bundle for active node %q", n.ID)
		}
	}

	if snap.RouteSetManifest != nil {
		var verified bool
		var mErr error
		for _, k := range keys {
			if _, _, err := VerifyRouteSetManifest(snap.RouteSetManifest, k, topo.Network.Name, now, false); err == nil {
				verified = true
				break
			} else {
				mErr = err
			}
		}
		if !verified {
			return nil, fmt.Errorf("verify snapshot route set manifest: %w", mErr)
		}
	}
	return topo, nil
}

func (rm *replicaManager) mirrorRouteSets(
	ctx context.Context,
	snap *ReplicaSnapshot,
	keys []ed25519.PublicKey,
	networkID string,
	now time.Time,
) error {
	var payload *RouteSetManifestPayload
	for _, k := range keys {
		if p, _, err := VerifyRouteSetManifest(snap.RouteSetManifest, k, networkID, now, false); err == nil {
			payload = p
			break
		}
	}
	if payload == nil {
		return ErrInvalidSignature
	}

	downloaded := make(map[string][]byte)
	for _, asset := range payload.Assets {
		if rm.server.routeSetMirror.HasAsset(asset.Name, asset.SHA256, asset.SHA256Gz) {
			continue
		}
		assetURL := fmt.Sprintf("%s/api/cp/replica/route-sets/files/%s", rm.primaryURL, url.PathEscape(asset.Name))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
		if err != nil {
			return err
		}
		resp, err := rm.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("fetch replicated route set %q: %w", asset.Name, err)
		}
		gzBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplicaAssetGzBytes+1))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("fetch replicated route set %q: HTTP %d", asset.Name, resp.StatusCode)
		}
		if readErr != nil {
			return fmt.Errorf("read replicated route set %q: %w", asset.Name, readErr)
		}
		if int64(len(gzBytes)) > maxReplicaAssetGzBytes {
			return fmt.Errorf("replicated route set %q exceeds max size", asset.Name)
		}
		downloaded[asset.Name] = gzBytes
	}

	return rm.server.routeSetMirror.ApplyReplicaState(snap.RouteSetManifest, keys, networkID, now, downloaded)
}

func (rm *replicaManager) mirrorBinaries(ctx context.Context, rawSums string) error {
	sumsMap, err := parseSHA256SUMS(rawSums)
	if err != nil {
		return fmt.Errorf("parse snapshot BinarySHA256SUMS: %w", err)
	}
	var mirroredSums strings.Builder
	for _, t := range allowedMirrorTargets {
		expectedHex, ok := lookupTargetHashInMap(sumsMap, t.os, t.arch, t.ext)
		if !ok {
			continue
		}
		if rm.server.binaryMirror.HasLocalBinary(t.os, t.arch, expectedHex) {
			mirroredSums.WriteString(expectedHex)
			mirroredSums.WriteString("  ")
			mirroredSums.WriteString(canonicalBinaryFilename(t.os, t.arch, t.ext))
			mirroredSums.WriteByte('\n')
			continue
		}

		binURL := fmt.Sprintf("%s/api/cp/replica/bin/%s/%s", rm.primaryURL, t.os, t.arch)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, binURL, nil)
		if err != nil {
			return err
		}
		resp, err := rm.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("fetch replicated binary %s/%s: %w", t.os, t.arch, err)
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			continue
		}
		binData, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplicaBinaryBytes+1))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("fetch replicated binary %s/%s: HTTP %d", t.os, t.arch, resp.StatusCode)
		}
		if readErr != nil {
			return fmt.Errorf("read replicated binary %s/%s: %w", t.os, t.arch, readErr)
		}
		if int64(len(binData)) > maxReplicaBinaryBytes {
			return fmt.Errorf("replicated binary %s/%s exceeds max size", t.os, t.arch)
		}
		if err := rm.server.binaryMirror.ApplyReplicaBinary(t.os, t.arch, expectedHex, binData); err != nil {
			return err
		}
		mirroredSums.WriteString(expectedHex)
		mirroredSums.WriteString("  ")
		mirroredSums.WriteString(canonicalBinaryFilename(t.os, t.arch, t.ext))
		mirroredSums.WriteByte('\n')
	}
	if mirroredSums.Len() > 0 {
		if err := rm.server.binaryMirror.WriteLocalSHA256SUMS(mirroredSums.String()); err != nil {
			return err
		}
	}
	return nil
}

func (rm *replicaManager) recordSyncResult(err error) {
	now := rm.server.now().UTC()
	rm.mu.Lock()
	rm.lastSyncAt = now
	if err != nil {
		rm.lastSyncErr = err.Error()
	} else {
		rm.lastSyncErr = ""
	}
	rm.mu.Unlock()
}

func (rm *replicaManager) allPeerBaseURLs(topo *Topology, includePrimary bool) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" {
			return
		}
		if _, err := validatePeerHTTPURL(u); err != nil {
			return
		}
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	for _, p := range rm.peers {
		add(p)
	}
	if topo == nil && rm.server.store != nil {
		if loaded, err := rm.server.store.Load(); err == nil {
			topo = loaded
		}
	}
	if topo != nil && topo.Network.ControlPlane != nil && topo.Network.ControlPlane.Replication != nil {
		for _, p := range topo.Network.ControlPlane.Replication.Peers {
			add(p)
		}
	}
	if includePrimary && rm.primaryURL != "" {
		add(rm.primaryURL)
	}
	return out
}

func (rm *replicaManager) NotifyPeers(rev uint64) {
	if rm == nil {
		return
	}
	peers := rm.allPeerBaseURLs(nil, false)
	if len(peers) == 0 {
		return
	}
	rm.loopMu.Lock()
	if rm.closed || rm.baseCtx.Err() != nil {
		rm.loopMu.Unlock()
		return
	}
	baseCtx := rm.baseCtx
	rm.asyncWG.Add(len(peers))
	rm.loopMu.Unlock()

	payload, _ := json.Marshal(map[string]any{"rev": rev})
	for _, base := range peers {
		go func(peerURL string) {
			defer rm.asyncWG.Done()
			ctx, cancel := context.WithTimeout(baseCtx, 3*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, peerURL+"/api/cp/replica/notify", bytes.NewReader(payload))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := rm.httpClient.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}(base)
	}
}

func (rm *replicaManager) ForwardFleetReport(report NodeStatusReport) {
	if rm == nil || report.NodeID == "" {
		return
	}
	peers := rm.allPeerBaseURLs(nil, true)
	if len(peers) == 0 {
		return
	}
	payload, err := json.Marshal(report)
	if err != nil {
		return
	}
	rm.loopMu.Lock()
	if rm.closed || rm.baseCtx.Err() != nil {
		rm.loopMu.Unlock()
		return
	}
	baseCtx := rm.baseCtx
	rm.asyncWG.Add(len(peers))
	rm.loopMu.Unlock()

	for _, base := range peers {
		go func(peerURL string) {
			defer rm.asyncWG.Done()
			ctx, cancel := context.WithTimeout(baseCtx, 3*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, peerURL+"/api/cp/replica/fleet", bytes.NewReader(payload))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := rm.httpClient.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}(base)
	}
}

func (s *Server) isMirror() bool {
	return s.replica != nil && s.replica.role == "mirror"
}

func (s *Server) authenticateReplicaPeer(w http.ResponseWriter, r *http.Request) bool {
	if got := r.Header.Get(adminTokenHeader); got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.adminToken)) == 1 {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !originMatchesHost(origin, r.Host) {
				writeJSONError(w, http.StatusForbidden, "forbidden: origin does not match host")
				return false
			}
		}
		return true
	}

	if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("Forwarded") != "" {
		writeJSONError(w, http.StatusForbidden, "forbidden: reverse-proxy headers rejected on replica contour")
		return false
	}

	addr, ok := extractRemoteIP(r.RemoteAddr)
	if !ok {
		writeJSONError(w, http.StatusForbidden, "forbidden: unparseable peer address")
		return false
	}
	if addr.IsLoopback() {
		return true
	}

	var topo *Topology
	if loaded, err := s.store.Load(); err == nil {
		topo = loaded
	}

	// Check configured Peers + PrimaryURL (matching host IP).
	if s.replica != nil {
		for _, peerURL := range s.replica.allPeerBaseURLs(topo, true) {
			if hostIPMatches(peerURL, addr) {
				return true
			}
		}
	}

	// Check active lighthouses in topology.yaml.
	if topo != nil {
		for i := range topo.Nodes {
			n := &topo.Nodes[i]
			if !n.IsActive() {
				continue
			}
			nodeIP, err := netip.ParseAddr(strings.TrimSpace(n.VPNIP))
			if err != nil || nodeIP.Unmap() != addr {
				continue
			}
			if rn, rErr := resolveNode(topo, n); rErr == nil && rn.AmLighthouse {
				return true
			}
		}
	}

	writeJSONError(w, http.StatusForbidden, fmt.Sprintf("forbidden: peer IP %s is not an authorized replica peer", addr.String()))
	return false
}

func hostIPMatches(rawURL string, remoteIP netip.Addr) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "" {
		if h, _, splitErr := net.SplitHostPort(rawURL); splitErr == nil {
			host = h
		} else {
			host = rawURL
		}
	}
	ip, err := netip.ParseAddr(stripSingleBrackets(strings.TrimSpace(host)))
	if err != nil {
		return false
	}
	return ip.Unmap() == remoteIP.Unmap()
}

func sha256HexString(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
