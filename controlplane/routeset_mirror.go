package controlplane

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/slackhq/nebula/routetable"
	"go.yaml.in/yaml/v3"
)

const (
	defaultRouteSetMaxCompressedBytes int64 = 64 << 20  // 64 MiB
	defaultRouteSetMaxExtractedBytes  int64 = 128 << 20 // 128 MiB
	defaultRouteSetManifestTTL              = 24 * time.Hour
	defaultRouteSetRefreshInterval          = 6 * time.Hour
	defaultRouteSetTickInterval             = 1 * time.Minute
	defaultRouteSetHTTPTimeout              = 60 * time.Second
	routeSetManifestRevFileName             = "manifest_rev.json"
	routeSetManifestFileName                = "manifest.json"
	routeSetAssetsDirName                   = "assets"
)

var (
	routeSetCGNATPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	routeSetThisNetworkPrefix = netip.MustParsePrefix("0.0.0.0/8")
	routeSetSiteLocalV6Prefix = netip.MustParsePrefix("fec0::/10")
	routeSetBroadcastV4       = netip.MustParseAddr("255.255.255.255")
)

type netIPLookupFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// RouteSetMirrorConfig configures the control-plane RouteSetMirror.
type RouteSetMirrorConfig struct {
	Store                  *Store
	Dir                    string
	SigningKey             ed25519.PrivateKey
	TrustedPublicKeys      []ed25519.PublicKey
	MirrorMode             bool
	CredsPath              string
	Now                    func() time.Time
	ManifestTTL            time.Duration
	DefaultRefreshInterval time.Duration
	TickInterval           time.Duration
	MaxCompressedBytes     int64
	MaxExtractedBytes      int64
	AllowLoopbackForTest   bool
	Logger                 *slog.Logger

	lookupNetIP netIPLookupFunc
}

type routeSetManifestRevState struct {
	ManifestRev uint64 `json:"manifest_rev"`
}

// RouteSetSourceStatus reports sanitized mirror state for a single declared route_set_source.
type RouteSetSourceStatus struct {
	Name          string    `json:"name"`
	Type          string    `json:"type"`
	Format        string    `json:"format"`
	URL           string    `json:"url,omitempty"`
	URLEnv        string    `json:"url_env,omitempty"`
	AuthEnv       string    `json:"auth_env,omitempty"`
	SHA256        string    `json:"sha256,omitempty"`
	SHA256Gz      string    `json:"sha256_gz,omitempty"`
	SizeBytes     int64     `json:"size_bytes,omitempty"`
	GzBytes       int64     `json:"gz_bytes,omitempty"`
	LastRefreshAt time.Time `json:"last_refresh_at,omitzero"`
	LastSuccessAt time.Time `json:"last_success_at,omitzero"`
	NextRefreshAt time.Time `json:"next_refresh_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	HasAsset      bool      `json:"has_asset"`
}

// RouteSetMirrorStatus reports the sanitized status of the route set mirror and signed manifest.
type RouteSetMirrorStatus struct {
	NetworkID     string                 `json:"network_id,omitempty"`
	ManifestRev   uint64                 `json:"manifest_rev"`
	GeneratedAt   time.Time              `json:"generated_at,omitzero"`
	ExpiresAt     time.Time              `json:"expires_at,omitzero"`
	AssetCount    int                    `json:"asset_count"`
	LastRefreshAt time.Time              `json:"last_refresh_at,omitzero"`
	LastError     string                 `json:"last_error,omitempty"`
	Sources       []RouteSetSourceStatus `json:"sources"`
}

type cachedRouteSetAsset struct {
	meta          RouteSetManifestAsset
	gzPath        string
	rawPath       string
	lastRefreshAt time.Time
	lastSuccessAt time.Time
	nextRefreshAt time.Time
	lastError     string
	sanitizedURL  string
	format        string
	urlEnv        string
	authEnv       string
	etag          string
	lastModified  string
}

// RouteSetMirror fetches, validates, caches, gzip-compresses, and signs route set assets
// declared in topology.yaml's route_set_sources.
type RouteSetMirror struct {
	store          *Store
	dir            string
	assetsDir      string
	revPath        string
	manifestPath   string
	signingKey     ed25519.PrivateKey
	pubKey         ed25519.PublicKey
	trustedKeys    []ed25519.PublicKey
	mirrorMode     bool
	credsPath      string
	now            func() time.Time
	manifestTTL    time.Duration
	defaultRefresh time.Duration
	tickInterval   time.Duration
	maxCompressed  int64
	maxExtracted   int64
	allowLoopback  bool
	logger         *slog.Logger
	httpClient     *http.Client

	notifyCh chan struct{}

	refreshMu sync.Mutex

	mu                  sync.RWMutex
	persistedRev        uint64
	networkID           string
	manifest            *SignedRouteSetManifest
	manifestPayload     *RouteSetManifestPayload
	manifestBytes       []byte
	manifestETag        string
	needsInitialPublish bool
	lastRefreshAt       time.Time
	lastError           string
	assets              map[string]*cachedRouteSetAsset
	sourceStates        map[string]*RouteSetSourceStatus

	loopMu  sync.Mutex
	started bool
	cancel  context.CancelFunc
	doneCh  chan struct{}
}

// NewRouteSetMirror constructs a RouteSetMirror backed by cfg.Dir.
func NewRouteSetMirror(cfg RouteSetMirrorConfig) (*RouteSetMirror, error) {
	if cfg.Store == nil {
		return nil, errors.New("route set mirror store is required")
	}
	dir := strings.TrimSpace(cfg.Dir)
	if dir == "" {
		dir = filepath.Join(filepath.Dir(cfg.Store.TopologyPath()), "route_sets_mirror")
	}
	var pubKey ed25519.PublicKey
	if !cfg.MirrorMode {
		if len(cfg.SigningKey) != ed25519.PrivateKeySize {
			return nil, ErrInvalidPrivateKey
		}
		var ok bool
		pubKey, ok = cfg.SigningKey.Public().(ed25519.PublicKey)
		if !ok || len(pubKey) != ed25519.PublicKeySize {
			return nil, ErrInvalidPublicKey
		}
	}
	var trustedKeys []ed25519.PublicKey
	for _, k := range cfg.TrustedPublicKeys {
		if len(k) != ed25519.PublicKeySize {
			return nil, ErrInvalidPublicKey
		}
		trustedKeys = append(trustedKeys, append(ed25519.PublicKey(nil), k...))
	}
	if len(pubKey) == ed25519.PublicKeySize && len(trustedKeys) == 0 {
		trustedKeys = []ed25519.PublicKey{append(ed25519.PublicKey(nil), pubKey...)}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	manifestTTL := cfg.ManifestTTL
	if manifestTTL <= 0 {
		manifestTTL = defaultRouteSetManifestTTL
	}
	defaultRefresh := cfg.DefaultRefreshInterval
	if defaultRefresh <= 0 {
		defaultRefresh = defaultRouteSetRefreshInterval
	}
	tickInterval := cfg.TickInterval
	if tickInterval <= 0 {
		tickInterval = defaultRouteSetTickInterval
	}
	maxCompressed := cfg.MaxCompressedBytes
	if maxCompressed <= 0 {
		maxCompressed = defaultRouteSetMaxCompressedBytes
	}
	maxExtracted := cfg.MaxExtractedBytes
	if maxExtracted <= 0 {
		maxExtracted = defaultRouteSetMaxExtractedBytes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	lookupFn := cfg.lookupNetIP
	if lookupFn == nil {
		lookupFn = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, network, host)
		}
	}

	assetsDir := filepath.Join(dir, routeSetAssetsDirName)
	if err := os.MkdirAll(assetsDir, 0700); err != nil {
		return nil, fmt.Errorf("create route set mirror assets dir: %w", err)
	}

	credsPath := strings.TrimSpace(cfg.CredsPath)
	if credsPath != "" {
		if _, err := loadRouteSetCreds(credsPath); err != nil {
			return nil, err
		}
	}

	m := &RouteSetMirror{
		store:               cfg.Store,
		dir:                 dir,
		assetsDir:           assetsDir,
		revPath:             filepath.Join(dir, routeSetManifestRevFileName),
		manifestPath:        filepath.Join(dir, routeSetManifestFileName),
		signingKey:          append(ed25519.PrivateKey(nil), cfg.SigningKey...),
		pubKey:              append(ed25519.PublicKey(nil), pubKey...),
		trustedKeys:         trustedKeys,
		mirrorMode:          cfg.MirrorMode,
		credsPath:           credsPath,
		now:                 nowFn,
		manifestTTL:         manifestTTL,
		defaultRefresh:      defaultRefresh,
		tickInterval:        tickInterval,
		maxCompressed:       maxCompressed,
		maxExtracted:        maxExtracted,
		allowLoopback:       cfg.AllowLoopbackForTest,
		logger:              logger,
		notifyCh:            make(chan struct{}, 1),
		needsInitialPublish: true,
		assets:              make(map[string]*cachedRouteSetAsset),
		sourceStates:        make(map[string]*RouteSetSourceStatus),
	}
	m.httpClient = newHardenedRouteSetHTTPClient(cfg.AllowLoopbackForTest, lookupFn)

	if err := m.loadPersistedState(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *RouteSetMirror) loadPersistedState() error {
	if rawRev, err := os.ReadFile(m.revPath); err == nil {
		var st routeSetManifestRevState
		if err := json.Unmarshal(rawRev, &st); err != nil {
			return fmt.Errorf("parse %s: %w", m.revPath, err)
		}
		m.persistedRev = st.ManifestRev
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", m.revPath, err)
	}

	rawManifest, err := os.ReadFile(m.manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", m.manifestPath, err)
	}

	var signed SignedRouteSetManifest
	if err := json.Unmarshal(rawManifest, &signed); err != nil {
		return nil
	}
	var payload *RouteSetManifestPayload
	for _, k := range m.trustedKeys {
		p, _, vErr := VerifyRouteSetManifest(&signed, k, "", m.now().UTC(), true)
		if vErr == nil {
			payload = p
			break
		}
	}
	if payload == nil {
		return nil
	}
	if payload.ManifestRev > m.persistedRev {
		m.persistedRev = payload.ManifestRev
	}

	loadedAssets := make(map[string]*cachedRouteSetAsset, len(payload.Assets))
	for _, a := range payload.Assets {
		gzPath := m.assetGzPath(a.Name, a.SHA256Gz)
		rawPath := m.assetRawPath(a.Name, a.SHA256)
		gzSum, gzSize, err := hashAndSizeFile(gzPath)
		if err != nil || gzSum != a.SHA256Gz || gzSize != a.GzBytes {
			return nil
		}
		loadedAssets[a.Name] = &cachedRouteSetAsset{
			meta:    a,
			gzPath:  gzPath,
			rawPath: rawPath,
		}
	}

	m.networkID = payload.NetworkID
	m.manifest = &signed
	m.manifestPayload = payload
	m.manifestBytes = rawManifest
	m.manifestETag = computeETag(rawManifest)
	m.assets = loadedAssets
	return nil
}

// Start starts the background refresh and half-life re-signing loop.
// In MirrorMode, RouteSetMirror is updated via ApplyReplicaState rather than external polling.
func (m *RouteSetMirror) Start(ctx context.Context) {
	if m.mirrorMode {
		return
	}
	m.loopMu.Lock()
	if m.started {
		m.loopMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	doneCh := make(chan struct{})
	m.started = true
	m.cancel = cancel
	m.doneCh = doneCh
	m.loopMu.Unlock()

	go m.runLoop(runCtx, doneCh)
}

// Stop stops the background loop and waits for it to exit.
func (m *RouteSetMirror) Stop() {
	m.loopMu.Lock()
	if !m.started {
		m.loopMu.Unlock()
		return
	}
	cancel := m.cancel
	doneCh := m.doneCh
	m.loopMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneCh != nil {
		<-doneCh
	}

	m.loopMu.Lock()
	m.started = false
	m.cancel = nil
	m.doneCh = nil
	m.loopMu.Unlock()
}

// NotifyTopologyChanged signals the background loop that topology.yaml has changed.
func (m *RouteSetMirror) NotifyTopologyChanged() {
	if m == nil {
		return
	}
	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
}

func (m *RouteSetMirror) runLoop(ctx context.Context, doneCh chan struct{}) {
	defer close(doneCh)

	if err := m.refreshTick(ctx, true); err != nil && ctx.Err() == nil {
		m.logger.Warn("initial route set mirror refresh failed", "error", sanitizeURLError(err).Error())
	}

	ticker := time.NewTicker(m.tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.notifyCh:
			if err := m.refreshTick(ctx, true); err != nil && ctx.Err() == nil {
				m.logger.Warn("topology-triggered route set refresh failed", "error", sanitizeURLError(err).Error())
			}
		case <-ticker.C:
			if err := m.refreshTick(ctx, false); err != nil && ctx.Err() == nil {
				m.logger.Warn("scheduled route set refresh failed", "error", sanitizeURLError(err).Error())
			}
		}
	}
}

// EnsureEmptyManifestIfUnpublished publishes a valid signed empty manifest when
// the stored topology has zero route_set_sources and no manifest is loaded yet.
func (m *RouteSetMirror) EnsureEmptyManifestIfUnpublished() error {
	if m.mirrorMode || len(m.signingKey) != ed25519.PrivateKeySize {
		return nil
	}
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	m.mu.RLock()
	hasManifest := m.manifest != nil
	m.mu.RUnlock()
	if hasManifest {
		return nil
	}

	topo, err := m.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(topo.RouteSetSources) != 0 {
		return nil
	}
	return m.publishManifestLocked(topo.Network.Name, nil, nil, m.now().UTC())
}

// RefreshOnce refreshes all declared route_set_sources from the current topology and signs an updated manifest.
func (m *RouteSetMirror) RefreshOnce(ctx context.Context) error {
	return m.refreshTick(ctx, true)
}

func (m *RouteSetMirror) refreshTick(ctx context.Context, forceAll bool) error {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	topo, err := m.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("load topology: %w", err)
	}

	now := m.now().UTC()
	var creds map[string]string
	if m.credsPath != "" {
		loaded, credErr := loadRouteSetCreds(m.credsPath)
		if credErr != nil {
			m.mu.Lock()
			m.lastRefreshAt = now
			m.lastError = credErr.Error()
			m.mu.Unlock()
			return credErr
		}
		creds = loaded
	}

	m.mu.RLock()
	prevAssets := make(map[string]*cachedRouteSetAsset, len(m.assets))
	for k, v := range m.assets {
		cp := *v
		prevAssets[k] = &cp
	}
	prevStates := make(map[string]*RouteSetSourceStatus, len(m.sourceStates))
	for k, v := range m.sourceStates {
		cp := *v
		prevStates[k] = &cp
	}
	prevPayload := m.manifestPayload
	prevNetID := m.networkID
	needsInitial := m.needsInitialPublish
	m.mu.RUnlock()

	sourceNames := make([]string, 0, len(topo.RouteSetSources))
	for name := range topo.RouteSetSources {
		sourceNames = append(sourceNames, name)
	}
	sort.Strings(sourceNames)

	nextAssets := make(map[string]*cachedRouteSetAsset, len(sourceNames))
	nextStates := make(map[string]*RouteSetSourceStatus, len(sourceNames))

	var errs []error
	assetsChanged := len(prevAssets) != len(sourceNames) || prevNetID != topo.Network.Name

	for _, name := range sourceNames {
		spec := topo.RouteSetSources[name]
		if !IsValidRouteSetAssetName(name) {
			errMsg := fmt.Sprintf("invalid route set asset name %q", name)
			errs = append(errs, errors.New(errMsg))
			nextStates[name] = &RouteSetSourceStatus{
				Name:          name,
				Type:          spec.Type,
				Format:        spec.Format,
				URLEnv:        spec.URLEnv,
				AuthEnv:       spec.AuthEnv,
				LastRefreshAt: now,
				LastError:     errMsg,
			}
			continue
		}

		interval := m.defaultRefresh
		if strings.TrimSpace(spec.RefreshInterval) != "" {
			if parsed, pErr := time.ParseDuration(strings.TrimSpace(spec.RefreshInterval)); pErr == nil && parsed > 0 {
				interval = parsed
			}
		}

		prevAsset := prevAssets[name]
		prevState := prevStates[name]
		st := &RouteSetSourceStatus{
			Name:    name,
			Type:    spec.Type,
			URLEnv:  spec.URLEnv,
			AuthEnv: spec.AuthEnv,
		}
		if prevState != nil {
			st.LastSuccessAt = prevState.LastSuccessAt
			st.NextRefreshAt = prevState.NextRefreshAt
			st.URL = prevState.URL
			st.Format = prevState.Format
		}
		if prevAsset != nil {
			st.SHA256 = prevAsset.meta.SHA256
			st.SHA256Gz = prevAsset.meta.SHA256Gz
			st.SizeBytes = prevAsset.meta.SizeBytes
			st.GzBytes = prevAsset.meta.GzBytes
			st.HasAsset = true
			if !prevAsset.lastSuccessAt.IsZero() {
				st.LastSuccessAt = prevAsset.lastSuccessAt
			}
		}

		due := forceAll || prevAsset == nil || prevAsset.nextRefreshAt.IsZero() || !now.Before(prevAsset.nextRefreshAt)
		if !due {
			nextAssets[name] = prevAsset
			nextStates[name] = st
			continue
		}

		st.LastRefreshAt = now
		updated, fetchErr := m.fetchValidateAndStoreAsset(ctx, name, spec, creds, prevAsset, now, interval)
		if fetchErr != nil {
			safeErr := sanitizeURLError(fetchErr)
			errMsg := safeErr.Error()
			st.LastError = errMsg
			st.NextRefreshAt = now.Add(interval)
			errs = append(errs, fmt.Errorf("source %s: %w", name, safeErr))
			if prevAsset != nil {
				// Keep last-known-good asset when refresh fails.
				prevCopy := *prevAsset
				prevCopy.lastRefreshAt = now
				prevCopy.nextRefreshAt = now.Add(interval)
				prevCopy.lastError = errMsg
				nextAssets[name] = &prevCopy
			}
			nextStates[name] = st
			continue
		}

		st.Format = updated.format
		st.URL = updated.sanitizedURL
		st.SHA256 = updated.meta.SHA256
		st.SHA256Gz = updated.meta.SHA256Gz
		st.SizeBytes = updated.meta.SizeBytes
		st.GzBytes = updated.meta.GzBytes
		st.LastSuccessAt = updated.lastSuccessAt
		st.NextRefreshAt = updated.nextRefreshAt
		st.LastError = ""
		st.HasAsset = true

		if prevAsset == nil || prevAsset.meta != updated.meta {
			assetsChanged = true
		}
		nextAssets[name] = updated
		nextStates[name] = st
	}

	halfLifeDue := prevPayload == nil ||
		needsInitial ||
		!now.Before(prevPayload.GeneratedAt.Add(m.manifestTTL/2)) ||
		!now.Before(prevPayload.ExpiresAt)

	if assetsChanged || halfLifeDue {
		if pubErr := m.publishManifestLocked(topo.Network.Name, nextAssets, nextStates, now); pubErr != nil {
			errs = append(errs, pubErr)
		}
	} else {
		m.mu.Lock()
		m.assets = nextAssets
		m.sourceStates = nextStates
		m.lastRefreshAt = now
		if len(errs) > 0 {
			m.lastError = errors.Join(errs...).Error()
		} else {
			m.lastError = ""
		}
		m.mu.Unlock()
	}

	// Prune obsolete or superseded asset files only after m.assets is published/swapped.
	m.pruneRemovedAssetFiles()

	if len(errs) > 0 {
		joined := errors.Join(errs...)
		m.mu.Lock()
		m.lastRefreshAt = now
		m.lastError = joined.Error()
		m.mu.Unlock()
		return joined
	}

	m.mu.Lock()
	m.lastRefreshAt = now
	m.lastError = ""
	m.mu.Unlock()
	return nil
}

func (m *RouteSetMirror) publishManifestLocked(
	networkID string,
	nextAssets map[string]*cachedRouteSetAsset,
	nextStates map[string]*RouteSetSourceStatus,
	now time.Time,
) error {
	if networkID == "" {
		return errors.New("route set manifest network_id cannot be empty")
	}

	assetList := make([]RouteSetManifestAsset, 0, len(nextAssets))
	for _, a := range nextAssets {
		assetList = append(assetList, a.meta)
	}
	sort.Slice(assetList, func(i, j int) bool {
		return assetList[i].Name < assetList[j].Name
	})

	m.mu.RLock()
	prevRev := m.persistedRev
	m.mu.RUnlock()

	unixNow := uint64(0)
	if now.Unix() > 0 {
		unixNow = uint64(now.Unix())
	}
	nextRev := prevRev + 1
	if unixNow > nextRev {
		nextRev = unixNow
	}
	if nextRev == 0 {
		nextRev = 1
	}

	revBytes, err := json.Marshal(routeSetManifestRevState{ManifestRev: nextRev})
	if err != nil {
		return fmt.Errorf("marshal manifest_rev: %w", err)
	}
	if err := atomicWriteFile(m.revPath, revBytes, 0600); err != nil {
		return fmt.Errorf("persist manifest_rev: %w", err)
	}

	payload := RouteSetManifestPayload{
		NetworkID:   networkID,
		ManifestRev: nextRev,
		GeneratedAt: now,
		ExpiresAt:   now.Add(m.manifestTTL),
		Assets:      assetList,
	}
	signed, err := SignRouteSetManifest(payload, m.signingKey)
	if err != nil {
		return fmt.Errorf("sign route set manifest: %w", err)
	}
	manifestBytes, err := json.Marshal(signed)
	if err != nil {
		return fmt.Errorf("marshal signed route set manifest: %w", err)
	}
	if err := atomicWriteFile(m.manifestPath, manifestBytes, 0600); err != nil {
		return fmt.Errorf("persist route set manifest: %w", err)
	}

	etag := computeETag(manifestBytes)

	m.mu.Lock()
	m.persistedRev = nextRev
	m.networkID = networkID
	m.manifest = signed
	m.manifestPayload = &payload
	m.manifestBytes = manifestBytes
	m.manifestETag = etag
	m.needsInitialPublish = false
	if nextAssets != nil {
		m.assets = nextAssets
	}
	if nextStates != nil {
		m.sourceStates = nextStates
	}
	m.mu.Unlock()
	return nil
}

func (m *RouteSetMirror) assetRawPath(name, sha256Hex string) string {
	return filepath.Join(m.assetsDir, name+"."+sha256Hex)
}

func (m *RouteSetMirror) assetGzPath(name, sha256GzHex string) string {
	return filepath.Join(m.assetsDir, name+"."+sha256GzHex+".gz")
}

func (m *RouteSetMirror) pruneRemovedAssetFiles() {
	m.mu.RLock()
	liveFiles := make(map[string]struct{}, len(m.assets)*2)
	for _, a := range m.assets {
		if a == nil {
			continue
		}
		if a.gzPath != "" {
			liveFiles[filepath.Base(a.gzPath)] = struct{}{}
		}
		if a.rawPath != "" {
			liveFiles[filepath.Base(a.rawPath)] = struct{}{}
		}
	}
	m.mu.RUnlock()

	entries, err := os.ReadDir(m.assetsDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		fn := ent.Name()
		if _, ok := liveFiles[fn]; !ok {
			_ = os.Remove(filepath.Join(m.assetsDir, fn))
		}
	}
}

func (m *RouteSetMirror) fetchValidateAndStoreAsset(
	ctx context.Context,
	name string,
	spec RouteSetSourceSpec,
	creds map[string]string,
	prev *cachedRouteSetAsset,
	now time.Time,
	interval time.Duration,
) (*cachedRouteSetAsset, error) {
	rawURL, err := resolveSourceURL(spec, creds)
	if err != nil {
		return nil, err
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid source URL")
	}
	if err := validateUpstreamURL(parsedURL, m.allowLoopback); err != nil {
		return nil, err
	}
	sanitizedURL := sanitizeURL(parsedURL)

	authHeader, err := resolveSourceAuthHeader(spec, creds)
	if err != nil {
		return nil, err
	}

	format := resolveSourceFormat(spec, parsedURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, sanitizeURLError(err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if prev != nil {
		if prev.etag != "" {
			req.Header.Set("If-None-Match", prev.etag)
		}
		if prev.lastModified != "" {
			req.Header.Set("If-Modified-Since", prev.lastModified)
		}
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, sanitizeURLError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && prev != nil {
		cp := *prev
		cp.lastRefreshAt = now
		cp.lastSuccessAt = now
		cp.nextRefreshAt = now.Add(interval)
		cp.lastError = ""
		cp.sanitizedURL = sanitizedURL
		cp.format = format
		cp.urlEnv = spec.URLEnv
		cp.authEnv = spec.AuthEnv
		return &cp, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream %s returned HTTP %d", sanitizedURL, resp.StatusCode)
	}

	bodyLimit := m.maxCompressed
	if format == "raw" {
		bodyLimit = m.maxExtracted
	}
	body, err := readBounded(resp.Body, bodyLimit, "upstream response")
	if err != nil {
		return nil, err
	}

	rawBytes, err := extractRouteSetPayload(body, format, spec.Type, spec.ArchiveMember, m.maxExtracted)
	if err != nil {
		return nil, err
	}

	if err := validateRouteSetContent(spec, rawBytes); err != nil {
		return nil, err
	}

	gzBytes, err := compressDeterministicGzip(rawBytes)
	if err != nil {
		return nil, fmt.Errorf("gzip asset %q: %w", name, err)
	}

	rawSum := sha256.Sum256(rawBytes)
	gzSum := sha256.Sum256(gzBytes)
	rawHex := hex.EncodeToString(rawSum[:])
	gzHex := hex.EncodeToString(gzSum[:])

	rawPath := m.assetRawPath(name, rawHex)
	gzPath := m.assetGzPath(name, gzHex)
	if err := atomicWriteFile(rawPath, rawBytes, 0600); err != nil {
		return nil, fmt.Errorf("write raw asset %q: %w", name, err)
	}
	if err := atomicWriteFile(gzPath, gzBytes, 0600); err != nil {
		return nil, fmt.Errorf("write gz asset %q: %w", name, err)
	}

	return &cachedRouteSetAsset{
		meta: RouteSetManifestAsset{
			Name:      name,
			Type:      spec.Type,
			SHA256:    rawHex,
			SHA256Gz:  gzHex,
			SizeBytes: int64(len(rawBytes)),
			GzBytes:   int64(len(gzBytes)),
		},
		gzPath:        gzPath,
		rawPath:       rawPath,
		lastRefreshAt: now,
		lastSuccessAt: now,
		nextRefreshAt: now.Add(interval),
		sanitizedURL:  sanitizedURL,
		format:        format,
		urlEnv:        spec.URLEnv,
		authEnv:       spec.AuthEnv,
		etag:          strings.TrimSpace(resp.Header.Get("ETag")),
		lastModified:  strings.TrimSpace(resp.Header.Get("Last-Modified")),
	}, nil
}

// Status returns a sanitized JSON-serializable summary of the mirror state.
func (m *RouteSetMirror) Status() RouteSetMirrorStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sources := make([]RouteSetSourceStatus, 0, len(m.sourceStates))
	for _, st := range m.sourceStates {
		sources = append(sources, *st)
	}
	sort.Slice(sources, func(i, j int) bool {
		return sources[i].Name < sources[j].Name
	})

	status := RouteSetMirrorStatus{
		NetworkID:     m.networkID,
		ManifestRev:   m.persistedRev,
		LastRefreshAt: m.lastRefreshAt,
		LastError:     m.lastError,
		Sources:       sources,
	}
	if m.manifestPayload != nil {
		status.ManifestRev = m.manifestPayload.ManifestRev
		status.GeneratedAt = m.manifestPayload.GeneratedAt
		status.ExpiresAt = m.manifestPayload.ExpiresAt
		status.AssetCount = len(m.manifestPayload.Assets)
	}
	return status
}

// ManifestBytes returns a copy of the signed manifest JSON bytes and its ETag.
func (m *RouteSetMirror) ManifestBytes() ([]byte, string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if len(m.manifestBytes) == 0 || m.manifest == nil {
		return nil, "", false
	}
	out := make([]byte, len(m.manifestBytes))
	copy(out, m.manifestBytes)
	return out, m.manifestETag, true
}

// OpenAssetGz opens the cached gzipped asset file for name and returns its size and ETag.
func (m *RouteSetMirror) OpenAssetGz(name string) (io.ReadCloser, int64, string, bool) {
	if !IsValidRouteSetAssetName(name) {
		return nil, 0, "", false
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	asset, ok := m.assets[name]
	if !ok || asset == nil || asset.gzPath == "" {
		return nil, 0, "", false
	}
	f, err := os.Open(asset.gzPath)
	if err != nil {
		return nil, 0, "", false
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, "", false
	}
	etag := `"` + asset.meta.SHA256Gz + `"`
	return f, info.Size(), etag, true
}

// SignedManifest returns a copy of the current SignedRouteSetManifest if published.
func (m *RouteSetMirror) SignedManifest() (*SignedRouteSetManifest, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.manifest == nil {
		return nil, false
	}
	cp := &SignedRouteSetManifest{
		Payload:   append(json.RawMessage(nil), m.manifest.Payload...),
		Signature: m.manifest.Signature,
	}
	return cp, true
}

// HasAsset reports whether name is cached with matching raw and gzipped SHA-256 digests.
func (m *RouteSetMirror) HasAsset(name, sha256Hex, sha256GzHex string) bool {
	if !IsValidRouteSetAssetName(name) {
		return false
	}
	m.mu.RLock()
	asset, ok := m.assets[name]
	m.mu.RUnlock()
	if !ok || asset == nil || asset.meta.SHA256 != sha256Hex || asset.meta.SHA256Gz != sha256GzHex {
		return false
	}
	sum, size, err := hashAndSizeFile(asset.gzPath)
	return err == nil && sum == sha256GzHex && size == asset.meta.GzBytes
}

// ApplyReplicaState verifies and installs a primary-signed manifest and its gzipped assets on a mirror.
func (m *RouteSetMirror) ApplyReplicaState(
	signed *SignedRouteSetManifest,
	trustedKeys []ed25519.PublicKey,
	expectedNetworkID string,
	now time.Time,
	downloadedGz map[string][]byte,
) error {
	if signed == nil {
		return nil
	}
	var payload *RouteSetManifestPayload
	var verifyErr error
	for _, k := range trustedKeys {
		if len(k) != ed25519.PublicKeySize {
			continue
		}
		p, _, err := VerifyRouteSetManifest(signed, k, expectedNetworkID, now, false)
		if err == nil {
			payload = p
			break
		}
		verifyErr = err
	}
	if payload == nil {
		if verifyErr != nil {
			return verifyErr
		}
		return ErrInvalidSignature
	}

	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	m.mu.RLock()
	curPayload := m.manifestPayload
	prevAssets := make(map[string]*cachedRouteSetAsset, len(m.assets))
	for k, v := range m.assets {
		prevAssets[k] = v
	}
	m.mu.RUnlock()

	if (curPayload != nil && payload.ManifestRev < curPayload.ManifestRev) || payload.ManifestRev < m.persistedRev {
		minRev := m.persistedRev
		if curPayload != nil && curPayload.ManifestRev > minRev {
			minRev = curPayload.ManifestRev
		}
		return fmt.Errorf("replicated manifest rev %d is older than current %d", payload.ManifestRev, minRev)
	}

	nextAssets := make(map[string]*cachedRouteSetAsset, len(payload.Assets))
	nextStates := make(map[string]*RouteSetSourceStatus, len(payload.Assets))

	for _, asset := range payload.Assets {
		if prev, ok := prevAssets[asset.Name]; ok && prev != nil &&
			prev.meta.SHA256 == asset.SHA256 && prev.meta.SHA256Gz == asset.SHA256Gz {
			if gzSum, gzSize, err := hashAndSizeFile(prev.gzPath); err == nil && gzSum == asset.SHA256Gz && gzSize == asset.GzBytes {
				cp := *prev
				cp.lastRefreshAt = now
				nextAssets[asset.Name] = &cp
				nextStates[asset.Name] = &RouteSetSourceStatus{
					Name:          asset.Name,
					Type:          asset.Type,
					SHA256:        asset.SHA256,
					SHA256Gz:      asset.SHA256Gz,
					SizeBytes:     asset.SizeBytes,
					GzBytes:       asset.GzBytes,
					LastRefreshAt: now,
					LastSuccessAt: now,
					HasAsset:      true,
				}
				continue
			}
		}

		gzBytes, ok := downloadedGz[asset.Name]
		if !ok {
			return fmt.Errorf("missing replicated route set asset %q", asset.Name)
		}
		if int64(len(gzBytes)) != asset.GzBytes {
			return fmt.Errorf("replicated route set %q gz size %d != manifest %d", asset.Name, len(gzBytes), asset.GzBytes)
		}
		gzSum := sha256.Sum256(gzBytes)
		if hex.EncodeToString(gzSum[:]) != asset.SHA256Gz {
			return fmt.Errorf("replicated route set %q gz sha256 mismatch", asset.Name)
		}
		rawBytes, err := extractRouteSetPayload(gzBytes, "gz", asset.Type, "", m.maxExtracted)
		if err != nil {
			return fmt.Errorf("decompress replicated route set %q: %w", asset.Name, err)
		}
		if int64(len(rawBytes)) != asset.SizeBytes {
			return fmt.Errorf("replicated route set %q raw size %d != manifest %d", asset.Name, len(rawBytes), asset.SizeBytes)
		}
		rawSum := sha256.Sum256(rawBytes)
		if hex.EncodeToString(rawSum[:]) != asset.SHA256 {
			return fmt.Errorf("replicated route set %q raw sha256 mismatch", asset.Name)
		}

		rawPath := m.assetRawPath(asset.Name, asset.SHA256)
		gzPath := m.assetGzPath(asset.Name, asset.SHA256Gz)
		if err := atomicWriteFile(rawPath, rawBytes, 0600); err != nil {
			return fmt.Errorf("write replicated raw asset %q: %w", asset.Name, err)
		}
		if err := atomicWriteFile(gzPath, gzBytes, 0600); err != nil {
			return fmt.Errorf("write replicated gz asset %q: %w", asset.Name, err)
		}

		nextAssets[asset.Name] = &cachedRouteSetAsset{
			meta:          asset,
			gzPath:        gzPath,
			rawPath:       rawPath,
			lastRefreshAt: now,
			lastSuccessAt: now,
		}
		nextStates[asset.Name] = &RouteSetSourceStatus{
			Name:          asset.Name,
			Type:          asset.Type,
			SHA256:        asset.SHA256,
			SHA256Gz:      asset.SHA256Gz,
			SizeBytes:     asset.SizeBytes,
			GzBytes:       asset.GzBytes,
			LastRefreshAt: now,
			LastSuccessAt: now,
			HasAsset:      true,
		}
	}

	revBytes, err := json.Marshal(routeSetManifestRevState{ManifestRev: payload.ManifestRev})
	if err != nil {
		return fmt.Errorf("marshal manifest_rev: %w", err)
	}
	if err := atomicWriteFile(m.revPath, revBytes, 0600); err != nil {
		return fmt.Errorf("persist manifest_rev: %w", err)
	}
	manifestBytes, err := json.Marshal(signed)
	if err != nil {
		return fmt.Errorf("marshal signed route set manifest: %w", err)
	}
	if err := atomicWriteFile(m.manifestPath, manifestBytes, 0600); err != nil {
		return fmt.Errorf("persist route set manifest: %w", err)
	}
	etag := computeETag(manifestBytes)

	m.mu.Lock()
	m.persistedRev = payload.ManifestRev
	m.networkID = payload.NetworkID
	m.manifest = &SignedRouteSetManifest{
		Payload:   append(json.RawMessage(nil), signed.Payload...),
		Signature: signed.Signature,
	}
	m.manifestPayload = payload
	m.manifestBytes = manifestBytes
	m.manifestETag = etag
	m.needsInitialPublish = false
	m.lastRefreshAt = now
	m.lastError = ""
	m.assets = nextAssets
	m.sourceStates = nextStates
	if len(trustedKeys) > 0 {
		m.trustedKeys = append([]ed25519.PublicKey(nil), trustedKeys...)
	}
	m.mu.Unlock()

	m.pruneRemovedAssetFiles()
	return nil
}

func loadRouteSetCreds(credsPath string) (map[string]string, error) {
	info, err := os.Stat(credsPath)
	if err != nil {
		return nil, fmt.Errorf("stat route set creds file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("route set creds file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("route set creds file has insecure permissions %04o (expected 0600)", info.Mode().Perm())
	}
	raw, err := os.ReadFile(credsPath)
	if err != nil {
		return nil, fmt.Errorf("read route set creds file: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]string{}, nil
	}
	var out map[string]string
	if err := yaml.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse route set creds file: %w", err)
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}

func lookupRouteSetCred(key string, creds map[string]string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	if v := os.Getenv(key); v != "" {
		return v
	}
	if creds != nil {
		if v := creds[key]; v != "" {
			return v
		}
	}
	return ""
}

func resolveSourceURL(spec RouteSetSourceSpec, creds map[string]string) (string, error) {
	if envName := strings.TrimSpace(spec.URLEnv); envName != "" {
		val := strings.TrimSpace(lookupRouteSetCred(envName, creds))
		if val == "" {
			return "", fmt.Errorf("url_env %q is not set", envName)
		}
		return val, nil
	}
	rawURL := strings.TrimSpace(spec.URL)
	if rawURL == "" {
		return "", errors.New("source URL is empty")
	}
	return rawURL, nil
}

func resolveSourceAuthHeader(spec RouteSetSourceSpec, creds map[string]string) (string, error) {
	envName := strings.TrimSpace(spec.AuthEnv)
	if envName == "" {
		return "", nil
	}
	val := strings.TrimSpace(lookupRouteSetCred(envName, creds))
	if val == "" {
		return "", fmt.Errorf("auth_env %q is not set", envName)
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		return "", fmt.Errorf("auth_env %q contains invalid control characters", envName)
	}
	lower := strings.ToLower(val)
	if strings.HasPrefix(lower, "bearer ") || strings.HasPrefix(lower, "basic ") {
		return val, nil
	}
	if strings.Contains(val, ":") && !strings.ContainsAny(val, " \t") {
		user, pass, _ := strings.Cut(val, ":")
		req, _ := http.NewRequest(http.MethodGet, "https://localhost/", nil)
		req.SetBasicAuth(user, pass)
		return req.Header.Get("Authorization"), nil
	}
	return "Bearer " + val, nil
}

func resolveSourceFormat(spec RouteSetSourceSpec, parsedURL *url.URL) string {
	if f := strings.TrimSpace(spec.Format); f != "" {
		return f
	}
	p := strings.ToLower(parsedURL.Path)
	switch {
	case strings.HasSuffix(p, ".tar.gz"), strings.HasSuffix(p, ".tgz"):
		return "tar.gz"
	case strings.HasSuffix(p, ".gz"):
		return "gz"
	case spec.ArchiveMember != "":
		return "tar.gz"
	default:
		return "raw"
	}
}

// sanitizeURLError recursively strips User, RawQuery, and Fragment from *url.Error values.
func sanitizeURLError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		sanitizedURL := sanitizeRawURL(urlErr.URL)
		inner := sanitizeURLError(urlErr.Err)
		if inner == nil {
			inner = errors.New("request failed")
		}
		sanitizedUE := &url.Error{
			Op:  urlErr.Op,
			URL: sanitizedURL,
			Err: inner,
		}
		if err == urlErr {
			return sanitizedUE
		}
		if prefix, found := strings.CutSuffix(err.Error(), ": "+urlErr.Error()); found {
			if urlErr.URL != "" {
				prefix = strings.ReplaceAll(prefix, urlErr.URL, sanitizedURL)
			}
			return fmt.Errorf("%s: %w", prefix, sanitizedUE)
		}
		return sanitizedUE
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts := joined.Unwrap()
		cleaned := make([]error, 0, len(parts))
		for _, p := range parts {
			if sp := sanitizeURLError(p); sp != nil {
				cleaned = append(cleaned, sp)
			}
		}
		return errors.Join(cleaned...)
	}
	return err
}

func sanitizeRawURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<redacted-url>"
	}
	return sanitizeURL(u)
}

func sanitizeURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.User = nil
	cp.RawQuery = ""
	cp.ForceQuery = false
	cp.Fragment = ""
	cp.RawFragment = ""
	return cp.String()
}

func newHardenedRouteSetHTTPClient(allowLoopback bool, lookupFn netIPLookupFunc) *http.Client {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
			}
			host = stripSingleBrackets(host)
			if host == "" {
				return nil, errors.New("empty dial host")
			}

			var addrs []netip.Addr
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
				if err := validateRemoteRouteSetIP(ip, allowLoopback); err != nil {
					return nil, err
				}
				addrs = []netip.Addr{ip.Unmap()}
			} else {
				if strings.Contains(host, "%") {
					return nil, errors.New("IP zone ID is not allowed")
				}
				lookupNet := "ip"
				switch network {
				case "tcp4":
					lookupNet = "ip4"
				case "tcp6":
					lookupNet = "ip6"
				}
				resolved, err := lookupFn(ctx, lookupNet, host)
				if err != nil {
					return nil, fmt.Errorf("resolve upstream host: %w", err)
				}
				if len(resolved) == 0 {
					return nil, errors.New("upstream host resolved to zero IP addresses")
				}
				validated := make([]netip.Addr, 0, len(resolved))
				for _, rip := range resolved {
					if err := validateRemoteRouteSetIP(rip, allowLoopback); err != nil {
						return nil, err
					}
					validated = append(validated, rip.Unmap())
				}
				addrs = validated
			}

			var lastErr error
			for _, ip := range addrs {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no dialable upstream addresses")
			}
			return nil, lastErr
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Transport: tr,
		Timeout:   defaultRouteSetHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if err := validateUpstreamURL(req.URL, allowLoopback); err != nil {
				return err
			}
			req.Header.Del("Referer")
			req.URL.User = nil
			if len(via) > 0 {
				if !sameHTTPOrigin(via[0].URL, req.URL) || !sameHTTPOrigin(via[len(via)-1].URL, req.URL) {
					req.Header.Del("Authorization")
					req.Header.Del("Cookie")
					req.Header.Del("Proxy-Authorization")
				}
			}
			return nil
		},
	}
}

func validateUpstreamURL(u *url.URL, allowLoopback bool) error {
	if u == nil {
		return errors.New("nil URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if allowLoopback {
		if scheme != "https" && scheme != "http" {
			return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
		}
	} else if scheme != "https" {
		return fmt.Errorf("upstream URL must use https scheme (got %q)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("upstream URL host is empty")
	}
	return nil
}

func sameHTTPOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(originHostPort(a), originHostPort(b))
}

func originHostPort(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

func validateRemoteRouteSetIP(ip netip.Addr, allowLoopback bool) error {
	if !ip.IsValid() {
		return errors.New("invalid IP address")
	}
	if ip.Zone() != "" {
		return errors.New("IP zone ID is not allowed")
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("loopback IP %s is blocked", ip)
	}
	if ip.IsUnspecified() || (ip.Is4() && routeSetThisNetworkPrefix.Contains(ip)) {
		return fmt.Errorf("unspecified IP %s is blocked", ip)
	}
	if ip.IsPrivate() {
		return fmt.Errorf("private/ULA IP %s is blocked", ip)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return fmt.Errorf("link-local IP %s is blocked", ip)
	}
	if ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("multicast IP %s is blocked", ip)
	}
	if ip.Is4() && routeSetCGNATPrefix.Contains(ip) {
		return fmt.Errorf("CGNAT IP %s is blocked", ip)
	}
	if ip.Is4() && ip == routeSetBroadcastV4 {
		return fmt.Errorf("broadcast IP %s is blocked", ip)
	}
	if ip.Is6() && routeSetSiteLocalV6Prefix.Contains(ip) {
		return fmt.Errorf("site-local IP %s is blocked", ip)
	}
	if !ip.IsGlobalUnicast() {
		return fmt.Errorf("non-global IP %s is blocked", ip)
	}
	return nil
}

func readBounded(r io.Reader, maxBytes int64, label string) ([]byte, error) {
	lr := &io.LimitedReader{R: r, N: maxBytes + 1}
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds max bytes %d", label, maxBytes)
	}
	return data, nil
}

func extractRouteSetPayload(body []byte, format, srcType, archiveMember string, maxExtracted int64) ([]byte, error) {
	switch format {
	case "raw":
		if int64(len(body)) > maxExtracted {
			return nil, fmt.Errorf("raw payload exceeds max bytes %d", maxExtracted)
		}
		return body, nil
	case "gz":
		gzr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("open gzip stream: %w", err)
		}
		defer gzr.Close()
		out, err := readBounded(gzr, maxExtracted, "gunzipped asset")
		if err != nil {
			return nil, err
		}
		if err := gzr.Close(); err != nil {
			return nil, fmt.Errorf("close gzip stream: %w", err)
		}
		return out, nil
	case "tar.gz":
		return extractTarGzMember(body, srcType, archiveMember, maxExtracted)
	default:
		return nil, fmt.Errorf("unsupported route set format %q", format)
	}
}

func extractTarGzMember(body []byte, srcType, archiveMember string, maxExtracted int64) ([]byte, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("open tar.gz gzip stream: %w", err)
	}
	defer gzr.Close()

	// Allow modest tar header/trailer overhead while capping total decompressed tar stream.
	streamLimit := maxExtracted + (1 << 20)
	if streamLimit < maxExtracted {
		streamLimit = maxExtracted
	}
	limitedGz := &io.LimitedReader{R: gzr, N: streamLimit + 1}
	tr := tar.NewReader(limitedGz)

	wantMember := normalizeTarMemberPattern(archiveMember)
	var matchedBytes []byte
	matchCount := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if limitedGz.N == 0 {
				return nil, fmt.Errorf("tar.gz stream exceeds max extracted bytes %d", maxExtracted)
			}
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		if limitedGz.N == 0 {
			return nil, fmt.Errorf("tar.gz stream exceeds max extracted bytes %d", maxExtracted)
		}

		// Skip PAX global headers before entry name validation.
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}

		if hdr.Typeflag == tar.TypeGNUSparse {
			return nil, fmt.Errorf("tar archive contains forbidden sparse entry %q", hdr.Name)
		}
		for k := range hdr.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse.") {
				return nil, fmt.Errorf("tar archive contains forbidden sparse PAX record %q", k)
			}
		}

		cleanName, err := validateAndCleanTarEntryName(hdr.Name)
		if err != nil {
			return nil, err
		}

		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("tar archive contains unsupported entry type %q for %q", hdr.Typeflag, cleanName)
		}

		if hdr.Size < 0 || hdr.Size > maxExtracted {
			return nil, fmt.Errorf("tar member %q size %d exceeds max extracted bytes %d", cleanName, hdr.Size, maxExtracted)
		}

		if !matchesTarMember(cleanName, srcType, wantMember) {
			continue
		}

		matchCount++
		if matchCount > 1 {
			return nil, fmt.Errorf("tar archive contains multiple matching entries for %q", cleanName)
		}
		data, err := readBounded(tr, maxExtracted, fmt.Sprintf("tar member %q", cleanName))
		if err != nil {
			return nil, err
		}
		matchedBytes = data
	}

	if matchCount == 0 {
		if wantMember != "" {
			return nil, fmt.Errorf("tar archive did not contain member %q", wantMember)
		}
		return nil, errors.New("tar archive did not contain a matching route set member")
	}
	if err := gzr.Close(); err != nil {
		return nil, fmt.Errorf("close tar.gz gzip stream: %w", err)
	}
	return matchedBytes, nil
}

func validateAndCleanTarEntryName(rawName string) (string, error) {
	if rawName == "" {
		return "", errors.New("tar archive contains empty entry name")
	}
	if strings.ContainsRune(rawName, '\x00') || strings.Contains(rawName, "\\") {
		return "", fmt.Errorf("tar entry %q contains unsafe characters", rawName)
	}
	if strings.HasPrefix(rawName, "/") {
		return "", fmt.Errorf("tar entry %q uses absolute path", rawName)
	}
	for _, seg := range strings.Split(rawName, "/") {
		if seg == ".." {
			return "", fmt.Errorf("tar entry %q contains path traversal", rawName)
		}
	}
	cleaned := rawName
	for strings.HasPrefix(cleaned, "./") {
		cleaned = strings.TrimPrefix(cleaned, "./")
	}
	cleaned = path.Clean(cleaned)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("tar entry %q resolves outside archive root", rawName)
	}
	return cleaned, nil
}

func normalizeTarMemberPattern(member string) string {
	m := strings.TrimSpace(member)
	if m == "" {
		return ""
	}
	m = strings.ReplaceAll(m, "\\", "/")
	for strings.HasPrefix(m, "./") {
		m = strings.TrimPrefix(m, "./")
	}
	return path.Clean(m)
}

func matchesTarMember(cleanName, srcType, wantMember string) bool {
	if wantMember != "" {
		if strings.Contains(wantMember, "/") {
			return cleanName == wantMember
		}
		return cleanName == wantMember || path.Base(cleanName) == wantMember
	}
	if srcType == "mmdb" {
		return strings.HasSuffix(strings.ToLower(cleanName), ".mmdb")
	}
	return true
}

func validateRouteSetContent(spec RouteSetSourceSpec, raw []byte) error {
	switch spec.Type {
	case "cidr":
		bounds := routetable.CIDRBounds{
			MinPrefixes: spec.MinPrefixes,
			MaxPrefixes: spec.MaxPrefixes,
			MinV4Bits:   8,
			MinV6Bits:   16,
		}
		matcher, err := routetable.ParseCIDR(bytes.NewReader(raw), int64(len(raw))+1, bounds)
		if err != nil {
			return fmt.Errorf("cidr sanity check failed: %w", err)
		}
		for _, expr := range spec.MustMatch {
			ip, err := netip.ParseAddr(strings.TrimSpace(expr))
			if err != nil {
				return fmt.Errorf("invalid cidr must_match canary %q: %w", expr, err)
			}
			if !matcher.Contains(ip) {
				return fmt.Errorf("cidr must_match canary %s not covered", ip)
			}
		}
		for _, expr := range spec.MustNotMatch {
			ip, err := netip.ParseAddr(strings.TrimSpace(expr))
			if err != nil {
				return fmt.Errorf("invalid cidr must_not_match canary %q: %w", expr, err)
			}
			if matcher.Contains(ip) {
				return fmt.Errorf("cidr must_not_match canary %s covered unexpectedly", ip)
			}
		}
		return nil

	case "mmdb":
		reader, err := routetable.OpenMMDBBytes(raw, routetable.MMDBOptions{Verify: true})
		if err != nil {
			return fmt.Errorf("mmdb sanity check failed: %w", err)
		}

		matchers := make(map[string]*routetable.MMDBMatcher)
		if err := verifyMMDBCanaries(reader, matchers, spec.MustMatch, true); err != nil {
			return err
		}
		if err := verifyMMDBCanaries(reader, matchers, spec.MustNotMatch, false); err != nil {
			return err
		}
		return nil

	case "domain":
		patterns, err := parseDomainRouteSetLines(raw, spec.MinPrefixes, spec.MaxPrefixes)
		if err != nil {
			return fmt.Errorf("domain sanity check failed: %w", err)
		}
		if err := verifyDomainCanaries(patterns, spec.MustMatch, true); err != nil {
			return err
		}
		if err := verifyDomainCanaries(patterns, spec.MustNotMatch, false); err != nil {
			return err
		}
		return nil

	case "mixed":
		prefixes, patterns, err := parseMixedRouteSetLines(raw, spec.MinPrefixes, spec.MaxPrefixes)
		if err != nil {
			return fmt.Errorf("mixed route set sanity check failed: %w", err)
		}
		if err := verifyMixedCanaries(prefixes, patterns, spec.MustMatch, true); err != nil {
			return err
		}
		if err := verifyMixedCanaries(prefixes, patterns, spec.MustNotMatch, false); err != nil {
			return err
		}
		return nil

	default:
		return fmt.Errorf("unsupported route set type %q", spec.Type)
	}
}

func parseDomainRouteSetLines(raw []byte, minEntries, maxEntries int) ([]string, error) {
	lines := strings.Split(string(raw), "\n")
	patterns := make([]string, 0, len(lines))
	for i, line := range lines {
		if i == 0 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		line = strings.ReplaceAll(line, "\r", "")
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		norm, err := validateRouteSetDomainPattern(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		patterns = append(patterns, norm)
	}
	if len(patterns) == 0 {
		return nil, errors.New("domain route set contains no domain entries")
	}
	if minEntries > 0 && len(patterns) < minEntries {
		return nil, fmt.Errorf("domain entry count %d < min_prefixes %d", len(patterns), minEntries)
	}
	if maxEntries > 0 && len(patterns) > maxEntries {
		return nil, fmt.Errorf("domain entry count %d > max_prefixes %d", len(patterns), maxEntries)
	}
	return patterns, nil
}

func parseMixedRouteSetLines(raw []byte, minEntries, maxEntries int) ([]netip.Prefix, []string, error) {
	lines := strings.Split(string(raw), "\n")
	var prefixes []netip.Prefix
	var patterns []string
	total := 0
	for i, line := range lines {
		if i == 0 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		line = strings.ReplaceAll(line, "\r", "")
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if p, ok, cidrErr := tryParseRouteSetCIDROrIP(line); ok {
			if cidrErr != nil {
				return nil, nil, fmt.Errorf("line %d: %w", i+1, cidrErr)
			}
			prefixes = append(prefixes, p)
			total++
			continue
		}
		norm, domErr := validateRouteSetDomainPattern(line)
		if domErr != nil {
			return nil, nil, fmt.Errorf("line %d: entry %q is neither a valid CIDR/IP nor a valid domain pattern (%v)", i+1, line, domErr)
		}
		patterns = append(patterns, norm)
		total++
	}
	if total == 0 {
		return nil, nil, errors.New("mixed route set contains no entries")
	}
	if minEntries > 0 && total < minEntries {
		return nil, nil, fmt.Errorf("mixed route set entry count %d < min_prefixes %d", total, minEntries)
	}
	if maxEntries > 0 && total > maxEntries {
		return nil, nil, fmt.Errorf("mixed route set entry count %d > max_prefixes %d", total, maxEntries)
	}
	return prefixes, patterns, nil
}

func tryParseRouteSetCIDROrIP(line string) (netip.Prefix, bool, error) {
	if strings.Contains(line, "/") {
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return netip.Prefix{}, true, fmt.Errorf("invalid CIDR %q: %w", line, err)
		}
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, true, fmt.Errorf("CIDR %q must not contain zone ID", line)
		}
		if p.Bits() == 0 {
			return netip.Prefix{}, true, fmt.Errorf("default route %q is not allowed", line)
		}
		if p.Addr().Is4() && p.Bits() < 8 {
			return netip.Prefix{}, true, fmt.Errorf("IPv4 prefix %q broader than /8 is not allowed", line)
		}
		if p.Addr().Is6() && p.Bits() < 16 {
			return netip.Prefix{}, true, fmt.Errorf("IPv6 prefix %q broader than /16 is not allowed", line)
		}
		return p.Masked(), true, nil
	}
	if ip, err := netip.ParseAddr(line); err == nil {
		if ip.Zone() != "" {
			return netip.Prefix{}, true, fmt.Errorf("IP %q must not contain zone ID", line)
		}
		if ip.Is4() {
			return netip.PrefixFrom(ip, 32), true, nil
		}
		return netip.PrefixFrom(ip, 128), true, nil
	}
	return netip.Prefix{}, false, nil
}

func validateRouteSetDomainPattern(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 255 {
		return "", fmt.Errorf("invalid domain pattern %q", raw)
	}
	if strings.ContainsAny(s, " \t\r\n/\\:@?&=!$,;()[]{}<>\"'`~|+*") && !strings.HasPrefix(s, "*.") {
		return "", fmt.Errorf("invalid domain pattern %q", raw)
	}
	wildcard := false
	trimmed := s
	if strings.HasPrefix(trimmed, "*.") {
		wildcard = true
		trimmed = strings.TrimPrefix(trimmed, "*.")
	} else if strings.HasPrefix(trimmed, ".") {
		wildcard = true
		trimmed = strings.TrimPrefix(trimmed, ".")
	}
	trimmed = strings.TrimSuffix(trimmed, ".")
	if trimmed == "" || len(trimmed) > 253 || strings.Contains(trimmed, "*") {
		return "", fmt.Errorf("invalid domain pattern %q", raw)
	}
	if strings.HasPrefix(trimmed, ".") || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("invalid domain pattern %q: empty label", raw)
	}
	labels := strings.Split(trimmed, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("invalid domain pattern %q: must include at least two labels", raw)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid domain pattern %q: invalid label length", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain pattern %q: label cannot start or end with '-'", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return "", fmt.Errorf("invalid domain pattern %q: invalid character %q", raw, c)
			}
		}
	}
	// Reject bare IPv4-like strings (all-numeric TLD) as domain patterns.
	lastLabel := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] < '0' || lastLabel[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", fmt.Errorf("invalid domain pattern %q: numeric TLD", raw)
	}
	norm := strings.ToLower(trimmed)
	if wildcard {
		return "*." + norm, nil
	}
	return norm, nil
}

func domainPatternMatches(pattern, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.HasPrefix(pattern, "*.") {
		base := strings.TrimPrefix(pattern, "*.")
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

func verifyDomainCanaries(patterns, exprs []string, expectMatch bool) error {
	for _, expr := range exprs {
		host := strings.TrimSpace(expr)
		if host == "" {
			return errors.New("empty domain canary")
		}
		matched := false
		for _, p := range patterns {
			if domainPatternMatches(p, host) {
				matched = true
				break
			}
		}
		if expectMatch && !matched {
			return fmt.Errorf("domain must_match canary %q not covered", expr)
		}
		if !expectMatch && matched {
			return fmt.Errorf("domain must_not_match canary %q covered unexpectedly", expr)
		}
	}
	return nil
}

func verifyMixedCanaries(prefixes []netip.Prefix, patterns, exprs []string, expectMatch bool) error {
	for _, expr := range exprs {
		s := strings.TrimSpace(expr)
		if s == "" {
			return errors.New("empty mixed route set canary")
		}
		matched := false
		if ip, err := netip.ParseAddr(s); err == nil {
			for _, p := range prefixes {
				if p.Contains(ip) {
					matched = true
					break
				}
			}
		} else {
			for _, p := range patterns {
				if domainPatternMatches(p, s) {
					matched = true
					break
				}
			}
		}
		if expectMatch && !matched {
			return fmt.Errorf("mixed must_match canary %q not covered", expr)
		}
		if !expectMatch && matched {
			return fmt.Errorf("mixed must_not_match canary %q covered unexpectedly", expr)
		}
	}
	return nil
}

func verifyMMDBCanaries(
	reader *routetable.MMDBReader,
	matchers map[string]*routetable.MMDBMatcher,
	exprs []string,
	expectMatch bool,
) error {
	for _, rawExpr := range exprs {
		ip, hasIP, country, err := parseMMDBCanary(rawExpr)
		if err != nil {
			return err
		}
		if !hasIP {
			cidrs, err := reader.ExtractCIDRs([]string{country})
			if err != nil {
				return fmt.Errorf("mmdb canary %q extract failed: %w", rawExpr, err)
			}
			if expectMatch && len(cidrs) == 0 {
				return fmt.Errorf("mmdb must_match canary country %s has no prefixes", country)
			}
			if !expectMatch && len(cidrs) > 0 {
				return fmt.Errorf("mmdb must_not_match canary country %s matched %d prefixes", country, len(cidrs))
			}
			continue
		}

		matcher, ok := matchers[country]
		if !ok {
			m, err := routetable.NewMMDBMatcher(reader, []string{country})
			if err != nil {
				return fmt.Errorf("mmdb canary %q matcher failed: %w", rawExpr, err)
			}
			matcher = m
			matchers[country] = m
		}
		matched := matcher.Contains(ip)
		if expectMatch && !matched {
			return fmt.Errorf("mmdb must_match canary %s=%s did not match", ip, country)
		}
		if !expectMatch && matched {
			return fmt.Errorf("mmdb must_not_match canary %s=%s matched unexpectedly", ip, country)
		}
	}
	return nil
}

func parseMMDBCanary(rawExpr string) (netip.Addr, bool, string, error) {
	s := strings.TrimSpace(rawExpr)
	if s == "" {
		return netip.Addr{}, false, "", errors.New("empty mmdb canary")
	}
	if strings.Contains(s, "=") {
		left, right, _ := strings.Cut(s, "=")
		left = strings.TrimSpace(left)
		right = strings.TrimSpace(right)
		if ip, err := netip.ParseAddr(stripSingleBrackets(left)); err == nil && right != "" {
			return ip, true, strings.ToUpper(right), nil
		}
		if ip, err := netip.ParseAddr(stripSingleBrackets(right)); err == nil && left != "" {
			return ip, true, strings.ToUpper(left), nil
		}
		return netip.Addr{}, false, "", fmt.Errorf("invalid mmdb canary %q", rawExpr)
	}
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		left := strings.TrimSpace(s[:idx])
		right := strings.TrimSpace(s[idx+1:])
		if len(right) == 2 && isASCIIAlpha(right) {
			if ip, err := netip.ParseAddr(stripSingleBrackets(left)); err == nil {
				return ip, true, strings.ToUpper(right), nil
			}
		}
	}
	if isASCIIAlpha(s) {
		return netip.Addr{}, false, strings.ToUpper(s), nil
	}
	return netip.Addr{}, false, "", fmt.Errorf("invalid mmdb canary %q (expected IP=CC or CC)", rawExpr)
}

func isASCIIAlpha(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func compressDeterministicGzip(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&buf, gzip.DefaultCompression)
	if err != nil {
		return nil, err
	}
	gzw.ModTime = time.Time{}
	gzw.OS = 255
	if _, err := gzw.Write(raw); err != nil {
		_ = gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func computeETag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func hashAndSizeFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), info.Size(), nil
}
