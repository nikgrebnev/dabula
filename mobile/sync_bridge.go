package mobile

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/controlplane"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvheader "gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	gvtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const (
	defaultSyncPollSec      = 60
	defaultRenewBeforeHours = 336 // 14 days
	mobileSyncHTTPTimeout   = 15 * time.Second
	mobileSyncOpTimeout     = 20 * time.Second
	meshHTTPPortMin         = 57000
	meshHTTPPortMax         = 57999
	meshHTTPPortCount       = meshHTTPPortMax - meshHTTPPortMin + 1
	maxSyncConfigBodyBytes  = 256 << 10
	maxRenewDHKeyRespBytes  = 16 << 10
)

type syncBridgeConfigJSON struct {
	Enabled               bool   `json:"enabled"`
	ControlPlaneURL       string `json:"control_plane_url"`
	NetworkID             string `json:"network_id"`
	NodeID                string `json:"node_id"`
	ControlPlanePublicKey string `json:"control_plane_public_key"`
	StateDir              string `json:"state_dir"`
	QRPayload             string `json:"qr_payload"`
	PollIntervalSec       int    `json:"poll_interval_sec"`
	AutoApply             *bool  `json:"auto_apply"`
	AutoRenew             *bool  `json:"auto_renew"`
	RenewBeforeHours      int    `json:"renew_before_hours"`
	BinaryVersion         string `json:"binary_version"`
}

type syncBundleSummaryJSON struct {
	Rev                uint64                            `json:"rev"`
	NetworkID          string                            `json:"network_id"`
	NodeID             string                            `json:"node_id"`
	ExitGroups         map[string]controlplane.ExitGroup `json:"exit_groups"`
	DefaultExitGroup   string                            `json:"default_exit_group"`
	DefaultAction      string                            `json:"default_action,omitempty"`
	Exits              []string                          `json:"exits"`
	Lighthouses        []controlplane.LighthouseEndpoint `json:"lighthouses"`
	DomainRoutes       []controlplane.DomainRoute        `json:"domain_routes"`
	RouteSets          []controlplane.RouteSetRef        `json:"route_sets"`
	DNSHostCount       int                               `json:"dns_host_count"`
	AppliedAt          int64                             `json:"applied_at,omitempty"`
	RestartRecommended bool                              `json:"restart_recommended,omitempty"`
}

type mobileRouteSetSummaryJSON struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Action    string   `json:"action"`
	Path      string   `json:"path,omitempty"`
	Asset     string   `json:"asset,omitempty"`
	Countries []string `json:"countries,omitempty"`
	Via       []string `json:"via,omitempty"`
	ExitGroup string   `json:"exit_group,omitempty"`
	Optional  bool     `json:"optional,omitempty"`
}

type mobileRouteSetStatusJSON struct {
	NetworkID         string                      `json:"network_id"`
	PendingSync       bool                        `json:"pending_sync"`
	DirectSuppressed  bool                        `json:"direct_suppressed"`
	BlockingRouteSets []string                    `json:"blocking_route_sets"`
	DefaultAction     string                      `json:"default_action"`
	RouteSets         []mobileRouteSetSummaryJSON `json:"route_sets"`
	ManifestRev       uint64                      `json:"manifest_rev"`
	Stale             bool                        `json:"stale"`
	LastSyncAt        time.Time                   `json:"last_sync_at,omitzero"`
	LastError         string                      `json:"last_error,omitempty"`
	VerifiedAssets    []string                    `json:"verified_assets"`
}

func defaultRouteSetStatusJSON(networkID string) string {
	raw, _ := json.Marshal(mobileRouteSetStatusJSON{
		NetworkID:         networkID,
		BlockingRouteSets: []string{},
		RouteSets:         []mobileRouteSetSummaryJSON{},
		VerifiedAssets:    []string{},
	})
	return string(raw)
}

type mobileSyncStatusJSON struct {
	Enabled            bool                              `json:"enabled"`
	Running            bool                              `json:"running"`
	Revoked            bool                              `json:"revoked"`
	NetworkID          string                            `json:"network_id"`
	NodeID             string                            `json:"node_id"`
	CurrentRev         uint64                            `json:"current_rev"`
	LastGoodRev        uint64                            `json:"last_good_rev"`
	PendingApproval    bool                              `json:"pending_approval"`
	PendingRev         uint64                            `json:"pending_rev"`
	CertNotAfterEpoch  int64                             `json:"cert_not_after_epoch"`
	LastAckEpoch       int64                             `json:"last_ack_epoch"`
	LastRollbackReason string                            `json:"last_rollback_reason"`
	LastError          string                            `json:"last_error"`
	ExitGroups         map[string]controlplane.ExitGroup `json:"exit_groups"`
	DefaultExitGroup   string                            `json:"default_exit_group"`
	DomainRoutes       []controlplane.DomainRoute        `json:"domain_routes"`
}

func defaultSyncStatusJSON() string {
	raw, _ := json.Marshal(mobileSyncStatusJSON{
		ExitGroups:   map[string]controlplane.ExitGroup{},
		DomainRoutes: []controlplane.DomainRoute{},
	})
	return string(raw)
}

type netRouteSetState struct {
	syncedLiveApplied     bool
	hasSyncedExitGroups   bool
	syncedExitGroups      map[string]controlplane.ExitGroup
	syncedRouteSets       []controlplane.RouteSetRef
	syncedDefaultAction   string
	hasLocalExitGroups    bool
	localExitGroups       map[string]controlplane.ExitGroup
	localRouteSets        []controlplane.RouteSetRef
	localDefaultAction    string
	appliedDefaultAction  bool
	offlineManifestRev    uint64
	offlineStale          bool
	offlineVerifiedAssets []string
	offlineErr            string
}

type mobileSyncBridge struct {
	multi *MultiNode

	configMu    sync.Mutex
	mu          sync.RWMutex
	runners     map[string]*netSyncRunner
	routeMu     sync.Mutex
	routeStates map[string]*netRouteSetState
	closed      bool

	// httpClientOverride allows tests to inject an *http.Client (e.g. httptest.Server.Client())
	// without bypassing SyncAgent / RenewalAgent HTTP logic.
	httpClientOverride func(networkID string) *http.Client
	nowFn              func() time.Time
}

func newMobileSyncBridge(m *MultiNode) *mobileSyncBridge {
	nowFn := time.Now
	if m != nil && m.nowFn != nil {
		nowFn = m.nowFn
	}
	return &mobileSyncBridge{
		multi:       m,
		runners:     make(map[string]*netSyncRunner),
		routeStates: make(map[string]*netRouteSetState),
		nowFn:       nowFn,
	}
}

func (b *mobileSyncBridge) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	runners := make([]*netSyncRunner, 0, len(b.runners))
	for _, r := range b.runners {
		runners = append(runners, r)
	}
	b.mu.Unlock()

	for _, r := range runners {
		_ = r.Close()
	}
	return nil
}

func (b *mobileSyncBridge) maybeInterceptFromNebula(netID string, pkt []byte) bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	closed := b.closed
	r := b.runners[netID]
	b.mu.RUnlock()
	if closed || r == nil || r.meshClient == nil {
		return false
	}
	return r.meshClient.maybeInterceptFromNebula(pkt)
}

func (b *mobileSyncBridge) configure(networkID string, syncConfigJSON string) error {
	b.configMu.Lock()
	defer b.configMu.Unlock()

	netID := strings.TrimSpace(networkID)
	mn := b.multi.networkByID(netID)
	if mn == nil {
		return fmt.Errorf("unknown network %q", networkID)
	}

	cfg, err := parseSyncBridgeConfigJSON(syncConfigJSON)
	if err != nil {
		return err
	}

	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return errors.New("sync bridge is closed")
	}
	prev := b.runners[netID]
	b.mu.RUnlock()

	if !cfg.Enabled {
		disabled := &netSyncRunner{
			bridge:       b,
			mobileNetID:  netID,
			enabled:      false,
			exitGroups:   map[string]controlplane.ExitGroup{},
			domainRoutes: []controlplane.DomainRoute{},
		}
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return errors.New("sync bridge is closed")
		}
		prev = b.runners[netID]
		b.runners[netID] = disabled
		b.mu.Unlock()
		if prev != nil {
			_ = prev.Close()
		}
		if err := b.clearSyncedRouteSets(mn); err != nil {
			return err
		}
		return nil
	}

	// Build and validate the new runner BEFORE closing prev so a failed
	// reconfigure leaves the previous active runner intact.
	runner, err := b.buildRunner(mn, cfg)
	if err != nil {
		return err
	}

	if prev != nil {
		_ = prev.Close()
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = runner.Close()
		return errors.New("sync bridge is closed")
	}
	b.runners[netID] = runner
	b.mu.Unlock()

	pubKey, err := controlplane.DecodePublicKey(cfg.ControlPlanePublicKey)
	if err != nil {
		return err
	}
	cpNetID := strings.TrimSpace(cfg.NetworkID)
	if cpNetID == "" {
		cpNetID = mn.id
	}

	if b.multi != nil && b.multi.blobStore != nil {
		stale, verifiedPins, verifyErr := b.multi.blobStore.VerifyOfflineOwner(netID, pubKey, cpNetID, b.nowFn().UTC())
		var manifestRev uint64
		if verifyErr == nil {
			if lm, _, lmErr := b.multi.blobStore.LoadOwnerManifest(netID); lmErr == nil && lm != nil {
				if lp, _, vpErr := controlplane.VerifyRouteSetManifest(lm, pubKey, cpNetID, b.nowFn().UTC(), true); vpErr == nil && lp != nil {
					manifestRev = lp.ManifestRev
				}
			}
		}
		b.recordOfflineVerifyResult(netID, manifestRev, stale, verifiedPins, verifyErr)
		if mn.ctrl != nil {
			mn.ctrl.ReloadRouteSets()
		}
	}

	if err := runner.startAgents(); err != nil {
		b.mu.Lock()
		if b.runners[netID] == runner {
			delete(b.runners, netID)
		}
		b.mu.Unlock()
		_ = runner.Close()
		return err
	}
	return nil
}

func (b *mobileSyncBridge) buildRunner(mn *muxNetwork, cfg syncBridgeConfigJSON) (*netSyncRunner, error) {
	pubKey, err := controlplane.DecodePublicKey(cfg.ControlPlanePublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid control_plane_public_key: %w", err)
	}
	stateDir := strings.TrimSpace(cfg.StateDir)
	if stateDir == "" {
		return nil, errors.New("state_dir is required")
	}

	autoApply := true
	if cfg.AutoApply != nil {
		autoApply = *cfg.AutoApply
	}
	autoRenew := true
	if cfg.AutoRenew != nil {
		autoRenew = *cfg.AutoRenew
	}

	qrPayload := strings.TrimSpace(cfg.QRPayload)
	if qrPayload == "" {
		qrPayload = strings.TrimSpace(mn.initialQR)
	}
	var prof *nebula.PhoneProfile
	var phoneCertPEM string
	var phoneCertNotAfter time.Time
	if qrPayload != "" {
		var err error
		prof, err = nebula.DecodePhoneProfileQR(qrPayload)
		if err != nil {
			return nil, fmt.Errorf("invalid qr_payload: %w", err)
		}
		pc, err := cert.UnmarshalCertificate(prof.PhoneCertVersion, prof.PhoneCert)
		if err != nil {
			return nil, fmt.Errorf("invalid phone certificate in qr_payload: %w", err)
		}
		pemBytes, err := pc.MarshalPEM()
		if err != nil {
			return nil, fmt.Errorf("marshal phone certificate PEM: %w", err)
		}
		phoneCertPEM = string(pemBytes)
		phoneCertNotAfter = pc.NotAfter().UTC()
	} else if autoRenew {
		return nil, errors.New("qr_payload is required when auto_renew is enabled")
	}

	cpNetID := strings.TrimSpace(cfg.NetworkID)
	if cpNetID == "" {
		cpNetID = mn.id
	}
	nodeID := strings.TrimSpace(cfg.NodeID)
	if nodeID == "" && prof != nil {
		nodeID = strings.TrimSpace(prof.Name)
	}
	if nodeID == "" {
		return nil, errors.New("node_id is required")
	}

	pollSec := cfg.PollIntervalSec
	if pollSec <= 0 {
		pollSec = defaultSyncPollSec
	}
	renewBeforeHours := cfg.RenewBeforeHours
	if renewBeforeHours <= 0 {
		renewBeforeHours = defaultRenewBeforeHours
	}

	var httpClient *http.Client
	var meshClient *mobileMeshHTTPClient
	if b.httpClientOverride != nil {
		httpClient = b.httpClientOverride(mn.id)
	}
	if httpClient == nil {
		mc, err := newMobileMeshHTTPClient(mn, mobileSyncHTTPTimeout)
		if err != nil {
			return nil, err
		}
		meshClient = mc
		httpClient = mc.httpClient
	}
	streamHTTPClient := buildMobileStreamHTTPClient(meshClient, httpClient)

	ctx, cancel := context.WithCancel(context.Background())
	r := &netSyncRunner{
		bridge:           b,
		multi:            b.multi,
		net:              mn,
		mobileNetID:      mn.id,
		cpNetworkID:      cpNetID,
		cpBaseURL:        strings.TrimRight(strings.TrimSpace(cfg.ControlPlaneURL), "/"),
		cpPubKey:         slices.Clone(pubKey),
		nodeID:           nodeID,
		enabled:          true,
		meshClient:       meshClient,
		httpClient:       httpClient,
		streamHTTPClient: streamHTTPClient,
		ctx:              ctx,
		cancel:           cancel,
		qrPayload:        qrPayload,
		profile:          prof,
		currentCertPEM:   phoneCertPEM,
		certNotAfter:     phoneCertNotAfter,
		autoRenew:        autoRenew,
		exitGroups:       map[string]controlplane.ExitGroup{},
		domainRoutes:     []controlplane.DomainRoute{},
		lighthouses:      []controlplane.LighthouseEndpoint{},
		exits:            []string{},
	}

	if prof != nil {
		renewCfg := controlplane.RenewalAgentConfig{
			ControlPlaneURL: cfg.ControlPlaneURL,
			NodeID:          nodeID,
			Curve:           prof.Curve.String(),
			RenewBefore:     time.Duration(renewBeforeHours) * time.Hour,
			HTTPClient:      httpClient,
			Now:             b.nowFn,
			CertNotAfter: func() time.Time {
				r.mu.RLock()
				t := r.certNotAfter
				r.mu.RUnlock()
				return t
			},
			CurrentCertPEM: func() string {
				r.mu.RLock()
				pemStr := r.currentCertPEM
				r.mu.RUnlock()
				return pemStr
			},
			GenerateKeyPair: func() (string, string, error) {
				r.mu.RLock()
				curve := r.profile.Curve
				r.mu.RUnlock()
				return generateMobileRenewalKeyPair(curve)
			},
			SignWithCurrentKey: func(payload []byte) ([]byte, error) {
				r.mu.RLock()
				curve := r.profile.Curve
				keyCopy := slices.Clone(r.profile.PhoneKey)
				r.mu.RUnlock()
				return r.signRenewPayload(ctx, curve, keyCopy, payload)
			},
			ApplyRenewedCert: func(applyCtx context.Context, newPrivKeyPEM string, resp *controlplane.RenewResponse) error {
				return r.applyRenewedCert(applyCtx, newPrivKeyPEM, resp)
			},
			OnError: func(err error) {
				r.recordLocalError(err)
			},
		}
		ra, err := controlplane.NewRenewalAgent(renewCfg)
		if err != nil {
			cancel()
			if meshClient != nil {
				_ = meshClient.Close()
			}
			return nil, fmt.Errorf("init renewal agent: %w", err)
		}
		r.renewalAgent = ra
	}

	syncCfg := controlplane.DefaultSyncAgentConfig()
	syncCfg.ControlPlaneURL = cfg.ControlPlaneURL
	syncCfg.NetworkID = cpNetID
	syncCfg.NodeID = nodeID
	syncCfg.ControlPlanePubKey = pubKey
	syncCfg.StateDir = stateDir
	syncCfg.BinaryVersion = strings.TrimSpace(cfg.BinaryVersion)
	syncCfg.PollInterval = time.Duration(pollSec) * time.Second
	syncCfg.RollbackTimeout = 2 * time.Second
	syncCfg.ProbeInterval = 50 * time.Millisecond
	syncCfg.AutoApply = autoApply
	syncCfg.HTTPClient = httpClient
	syncCfg.StreamHTTPClient = streamHTTPClient
	syncCfg.Now = b.nowFn
	if b.multi != nil && b.multi.blobStore != nil {
		syncCfg.BlobStore = b.multi.blobStore
		syncCfg.OwnerID = mn.id
		syncCfg.ReferencedAssets = func() []string {
			return b.referencedAssetsFor(mn.id)
		}
		syncCfg.OnAssetsUpdated = func() {
			if mn.ctrl != nil {
				mn.ctrl.ReloadRouteSets()
			}
		}
	}
	if prof != nil {
		syncCfg.CertNotAfter = func() time.Time {
			r.mu.RLock()
			t := r.certNotAfter
			r.mu.RUnlock()
			return t
		}
	}
	syncCfg.HotApply = func(applyCtx context.Context, bundle *controlplane.SignedConfigBundle) error {
		return r.applyBundleToMobileNetwork(applyCtx, bundle, false)
	}
	syncCfg.RestartApply = func(applyCtx context.Context, bundle *controlplane.SignedConfigBundle, _ string) error {
		return r.applyBundleToMobileNetwork(applyCtx, bundle, true)
	}
	syncCfg.ConnectivityProbe = func(_ context.Context) error {
		if r.multi == nil {
			return nil
		}
		return r.multi.ensureRunning()
	}
	syncCfg.OnPendingBundle = func(bundle *controlplane.SignedConfigBundle) {
		r.notifyPendingBundle(bundle)
	}
	syncCfg.OnForceRotate = func(_ context.Context) {
		if r.renewalAgent != nil {
			r.renewalAgent.TriggerForceRotate()
		}
	}
	syncCfg.OnError = func(err error) {
		r.recordLocalError(err)
	}

	sa, err := controlplane.NewSyncAgent(syncCfg)
	if err != nil {
		cancel()
		if r.renewalAgent != nil {
			_ = r.renewalAgent.Close()
		}
		if meshClient != nil {
			_ = meshClient.Close()
		}
		return nil, fmt.Errorf("init sync agent: %w", err)
	}
	r.syncAgent = sa
	return r, nil
}

func (r *netSyncRunner) startAgents() error {
	if err := r.syncAgent.Start(r.ctx); err != nil {
		return fmt.Errorf("start sync agent: %w", err)
	}
	if r.autoRenew && r.renewalAgent != nil {
		if err := r.renewalAgent.Start(r.ctx); err != nil {
			return fmt.Errorf("start renewal agent: %w", err)
		}
	}
	return nil
}

func (b *mobileSyncBridge) runnerFor(networkID string) (*netSyncRunner, error) {
	id := strings.TrimSpace(networkID)
	if id == "" || b.multi.networkByID(id) == nil {
		return nil, fmt.Errorf("unknown network %q", networkID)
	}
	b.mu.RLock()
	closed := b.closed
	r := b.runners[id]
	b.mu.RUnlock()
	if closed {
		return nil, errors.New("sync bridge is closed")
	}
	if r == nil || !r.enabled || r.syncAgent == nil {
		return nil, fmt.Errorf("control plane sync is not enabled for network %q", networkID)
	}
	return r, nil
}

func (b *mobileSyncBridge) triggerSyncNow(networkID string) error {
	r, err := b.runnerFor(networkID)
	if err != nil {
		return err
	}
	if !r.beginOp() {
		return errors.New("sync runner is closing")
	}
	defer r.endOp()

	ctx, cancel := context.WithTimeout(r.ctx, mobileSyncOpTimeout)
	defer cancel()
	_, err = r.syncAgent.PollOnce(ctx)
	return err
}

func (b *mobileSyncBridge) setAutoApply(networkID string, autoApply bool) error {
	r, err := b.runnerFor(networkID)
	if err != nil {
		return err
	}
	r.syncAgent.SetAutoApply(autoApply)
	return nil
}

func (b *mobileSyncBridge) approvePending(networkID string) error {
	r, err := b.runnerFor(networkID)
	if err != nil {
		return err
	}
	if !r.beginOp() {
		return errors.New("sync runner is closing")
	}
	defer r.endOp()

	ctx, cancel := context.WithTimeout(r.ctx, mobileSyncOpTimeout)
	defer cancel()
	_, err = r.syncAgent.ApprovePending(ctx)
	return err
}

func (b *mobileSyncBridge) statusJSON(networkID string) string {
	id := strings.TrimSpace(networkID)
	b.mu.RLock()
	r := b.runners[id]
	b.mu.RUnlock()
	if r == nil {
		return defaultSyncStatusJSON()
	}
	return r.statusJSON()
}

type netSyncRunner struct {
	bridge      *mobileSyncBridge
	multi       *MultiNode
	net         *muxNetwork
	mobileNetID string
	cpNetworkID string
	cpBaseURL   string
	cpPubKey    ed25519.PublicKey
	nodeID      string
	enabled     bool
	autoRenew   bool

	meshClient       *mobileMeshHTTPClient
	httpClient       *http.Client
	streamHTTPClient *http.Client
	syncAgent        *controlplane.SyncAgent
	renewalAgent     *controlplane.RenewalAgent

	ctx       context.Context
	cancel    context.CancelFunc
	closing   atomic.Bool
	opMu      sync.Mutex
	opWG      sync.WaitGroup
	cbWG      sync.WaitGroup
	closeOnce sync.Once

	mu               sync.RWMutex
	qrPayload        string
	profile          *nebula.PhoneProfile
	currentCertPEM   string
	certNotAfter     time.Time
	exitGroups       map[string]controlplane.ExitGroup
	defaultExitGroup string
	domainRoutes     []controlplane.DomainRoute
	lighthouses      []controlplane.LighthouseEndpoint
	exits            []string
	lastLocalErr     string
}

func (r *netSyncRunner) beginOp() bool {
	if r == nil {
		return false
	}
	r.opMu.Lock()
	defer r.opMu.Unlock()
	if r.closing.Load() {
		return false
	}
	r.opWG.Add(1)
	return true
}

func (r *netSyncRunner) endOp() {
	r.opWG.Done()
}

func (r *netSyncRunner) dispatchCallback(fn func()) {
	if r == nil || fn == nil {
		return
	}
	r.opMu.Lock()
	if r.closing.Load() {
		r.opMu.Unlock()
		return
	}
	r.cbWG.Add(1)
	r.opMu.Unlock()
	go func() {
		defer r.cbWG.Done()
		fn()
	}()
}

func (r *netSyncRunner) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		r.opMu.Lock()
		r.closing.Store(true)
		r.opMu.Unlock()

		if r.cancel != nil {
			r.cancel()
		}
		if r.syncAgent != nil {
			_ = r.syncAgent.Close()
		}
		if r.renewalAgent != nil {
			_ = r.renewalAgent.Close()
		}
		r.opWG.Wait()
		r.cbWG.Wait()
		if r.streamHTTPClient != nil {
			r.streamHTTPClient.CloseIdleConnections()
		}
		if r.meshClient != nil {
			_ = r.meshClient.Close()
		}
	})
	return nil
}

func (r *netSyncRunner) recordLocalError(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	r.lastLocalErr = err.Error()
	r.mu.Unlock()
}

func (r *netSyncRunner) applyBundleToMobileNetwork(_ context.Context, bundle *controlplane.SignedConfigBundle, restartRecommended bool) error {
	if bundle == nil {
		return errors.New("bundle is nil")
	}

	// 1. Parse and validate all DNS bridge payloads BEFORE mutating any state so
	// an invalid domain_routes/exit_groups/hosts entry never leaves dnsBridge half-updated.
	hostsPayload := make(map[string]any, len(bundle.Hot.DNSHosts))
	for rawHost, rawIPs := range bundle.Hot.DNSHosts {
		parts := strings.Split(rawIPs, ",")
		ips := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				ips = append(ips, s)
			}
		}
		if len(ips) == 1 {
			hostsPayload[rawHost] = ips[0]
		} else if len(ips) > 1 {
			hostsPayload[rawHost] = ips
		}
	}
	hostsBytes, err := json.Marshal(hostsPayload)
	if err != nil {
		return fmt.Errorf("marshal dns_hosts: %w", err)
	}
	parsedHosts, err := parseMobileMeshHostsJSON(string(hostsBytes))
	if err != nil {
		return fmt.Errorf("validate mesh hosts: %w", err)
	}

	groupsPayload := make(map[string][]string, len(bundle.Hot.ExitGroups))
	for name, eg := range bundle.Hot.ExitGroups {
		ips := make([]string, 0, len(eg.Exits))
		for _, rawIP := range eg.Exits {
			trimmed := strings.TrimSpace(rawIP)
			if ip, parseErr := netip.ParseAddr(trimmed); parseErr == nil && ip.IsValid() && !ip.IsUnspecified() {
				ips = append(ips, ip.Unmap().String())
			}
		}
		groupsPayload[name] = ips
	}
	groupsBytes, err := json.Marshal(groupsPayload)
	if err != nil {
		return fmt.Errorf("marshal exit_groups: %w", err)
	}
	parsedGroups, err := parseMobileExitGroupsJSON(string(groupsBytes))
	if err != nil {
		return fmt.Errorf("validate exit groups: %w", err)
	}

	routesPayload := make([]rawMobileDomainRoute, 0, len(bundle.Hot.DomainRoutes))
	for _, dr := range bundle.Hot.DomainRoutes {
		routesPayload = append(routesPayload, rawMobileDomainRoute{
			Pattern:   dr.Pattern,
			ExitGroup: dr.ExitGroup,
			ExitIP:    dr.ExitIP,
			Action:    dr.Action,
		})
	}
	routesBytes, err := json.Marshal(routesPayload)
	if err != nil {
		return fmt.Errorf("marshal domain_routes: %w", err)
	}
	parsedRoutes, err := parseMobileDomainRoutesJSON(string(routesBytes))
	if err != nil {
		return fmt.Errorf("validate domain routes: %w", err)
	}

	ns, err := r.multi.resolveDNSNetState(r.mobileNetID)
	if err != nil {
		return err
	}
	for i, rt := range parsedRoutes {
		if rt.ExitIP.IsValid() && ns.vpnIP.IsValid() && rt.ExitIP.Unmap() == ns.vpnIP {
			return fmt.Errorf("domain_routes[%d].exit_ip %s matches node own overlay address", i, rt.ExitIP)
		}
		if rt.ExitGroup != "" {
			if _, ok := parsedGroups[rt.ExitGroup]; !ok {
				return fmt.Errorf("domain_routes[%d].exit_group %q does not exist in exit_groups", i, rt.ExitGroup)
			}
		}
	}

	// Validate exit pool slice before committing DNS/exit updates.
	var exitPool []string
	if bundle.Hot.DefaultExitGroup != "" {
		if eg, ok := bundle.Hot.ExitGroups[bundle.Hot.DefaultExitGroup]; ok {
			for _, raw := range eg.Exits {
				if ip, parseErr := netip.ParseAddr(strings.TrimSpace(raw)); parseErr == nil && ip.IsValid() && !ip.IsUnspecified() {
					exitPool = append(exitPool, ip.Unmap().String())
				}
			}
		}
	} else {
		for _, raw := range bundle.Hot.Exits {
			if ip, parseErr := netip.ParseAddr(strings.TrimSpace(raw)); parseErr == nil && ip.IsValid() && !ip.IsUnspecified() {
				exitPool = append(exitPool, ip.Unmap().String())
			}
		}
	}

	// 2. Apply atomically under ns.mu.Lock() with full rollback if UpdateDomainRoutes fails.
	ns.mu.Lock()
	prevHosts := ns.hosts
	prevGroups := ns.exitGroups
	ns.resolver.UpdateHosts(parsedHosts)
	ns.hosts = cloneAddrMap(parsedHosts)
	ns.resolver.UpdateExitGroups(parsedGroups)
	ns.exitGroups = cloneAddrMap(parsedGroups)
	if err := ns.resolver.UpdateDomainRoutes(parsedRoutes); err != nil {
		ns.resolver.UpdateHosts(prevHosts)
		ns.hosts = prevHosts
		ns.resolver.UpdateExitGroups(prevGroups)
		ns.exitGroups = prevGroups
		ns.mu.Unlock()
		return fmt.Errorf("apply domain routes: %w", err)
	}
	ns.routes = slices.Clone(parsedRoutes)
	ns.mu.Unlock()

	// 3. Apply exit groups, route_sets, default_action (merged with local
	// overrides so incoming bundles never clobber user overrides) and exit pool.
	if err := r.bridge.applySyncedBundleRouteState(r.net, bundle); err != nil {
		return fmt.Errorf("update exit client route_sets: %w", err)
	}
	if r.net != nil && r.net.ctrl != nil {
		if err := r.net.ctrl.SetExitPool(exitPool); err != nil {
			return fmt.Errorf("update exit pool: %w", err)
		}
	}
	if r.syncAgent != nil {
		r.syncAgent.TriggerAssetReconcile()
	}

	nowEpoch := r.bridge.nowFn().UTC().Unix()
	cachedGroups := cloneControlPlaneExitGroups(bundle.Hot.ExitGroups)
	cachedRoutes := slices.Clone(bundle.Hot.DomainRoutes)
	cachedExits := slices.Clone(bundle.Hot.Exits)
	cachedLHs := cloneLighthouseEndpoints(bundle.Hot.Lighthouses)

	r.mu.Lock()
	r.exitGroups = cachedGroups
	r.defaultExitGroup = bundle.Hot.DefaultExitGroup
	r.domainRoutes = cachedRoutes
	r.exits = cachedExits
	r.lighthouses = cachedLHs
	r.lastLocalErr = ""
	r.mu.Unlock()

	if r.multi.cb != nil {
		summary := buildBundleSummaryJSON(bundle, nowEpoch, restartRecommended)
		cb := r.multi.cb
		netID := r.mobileNetID
		r.dispatchCallback(func() {
			cb.OnConfigSynced(netID, summary)
		})
	}
	return nil
}

func (r *netSyncRunner) notifyPendingBundle(bundle *controlplane.SignedConfigBundle) {
	if bundle == nil || r.multi.cb == nil {
		return
	}
	summary := buildBundleSummaryJSON(bundle, 0, false)
	cb := r.multi.cb
	netID := r.mobileNetID
	r.dispatchCallback(func() {
		cb.OnSyncPendingApproval(netID, summary)
	})
}

func (r *netSyncRunner) signRenewPayload(ctx context.Context, curve cert.Curve, phoneKey []byte, payload []byte) ([]byte, error) {
	switch curve {
	case cert.Curve_CURVE25519:
		if len(phoneKey) == ed25519.PrivateKeySize {
			return ed25519.Sign(phoneKey, payload), nil
		}
		cpDHPub, err := r.fetchAndVerifyRenewalDHKey(ctx)
		if err != nil {
			return nil, err
		}
		return controlplane.ComputeX25519RenewalProof(phoneKey, cpDHPub, payload)
	case cert.Curve_P256:
		return signP256Proof(phoneKey, payload)
	default:
		return nil, fmt.Errorf("unsupported curve %s for mobile renewal proof", curve.String())
	}
}

func (r *netSyncRunner) fetchAndVerifyRenewalDHKey(ctx context.Context) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, mobileSyncHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, r.cpBaseURL+"/api/cp/renew/key", nil)
	if err != nil {
		return nil, fmt.Errorf("build renew DH key request: %w", err)
	}
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch /api/cp/renew/key: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRenewDHKeyRespBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /api/cp/renew/key returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRenewDHKeyRespBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read /api/cp/renew/key response: %w", err)
	}
	if len(body) > maxRenewDHKeyRespBytes {
		return nil, errors.New("/api/cp/renew/key response too large")
	}

	var keyResp struct {
		DHPublicKey string `json:"dh_public_key"`
		Signature   string `json:"signature"`
	}
	if err := json.Unmarshal(body, &keyResp); err != nil {
		return nil, fmt.Errorf("decode /api/cp/renew/key response: %w", err)
	}
	dhPub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyResp.DHPublicKey))
	if err != nil {
		return nil, fmt.Errorf("decode dh_public_key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyResp.Signature))
	if err != nil {
		return nil, fmt.Errorf("decode dh_public_key signature: %w", err)
	}
	if err := controlplane.VerifySignedDHPublicKey(r.cpPubKey, dhPub, sig); err != nil {
		return nil, err
	}
	return dhPub, nil
}

func (r *netSyncRunner) applyRenewedCert(_ context.Context, newPrivKeyPEM string, resp *controlplane.RenewResponse) error {
	if resp == nil {
		return errors.New("renew response is nil")
	}
	newPriv, restPriv, curve, err := cert.UnmarshalPrivateKeyFromPEM([]byte(newPrivKeyPEM))
	if err != nil || len(bytes.TrimSpace(restPriv)) > 0 {
		return fmt.Errorf("parse renewed private key: %w", err)
	}
	newCert, restCert, err := cert.UnmarshalCertificateFromPEM([]byte(resp.CertPEM))
	if err != nil {
		return fmt.Errorf("parse renewed certificate: %w", err)
	}
	if len(bytes.TrimSpace(restCert)) > 0 {
		return errors.New("renewed certificate PEM contains trailing data")
	}
	if newCert.IsCA() {
		return errors.New("renewed certificate must not be a CA")
	}
	if newCert.Curve() != curve {
		return fmt.Errorf("renewed certificate curve %s does not match private key curve %s", newCert.Curve(), curve)
	}
	if err := newCert.VerifyPrivateKey(curve, newPriv); err != nil {
		return fmt.Errorf("renewed keypair mismatch: %w", err)
	}
	newCertRaw, err := newCert.Marshal()
	if err != nil {
		return fmt.Errorf("marshal renewed certificate: %w", err)
	}
	newCertPEMBytes, err := newCert.MarshalPEM()
	if err != nil {
		return fmt.Errorf("marshal renewed certificate PEM: %w", err)
	}

	r.mu.RLock()
	curQR := r.qrPayload
	r.mu.RUnlock()

	baseProf, err := nebula.DecodePhoneProfileQR(curQR)
	if err != nil {
		return fmt.Errorf("decode current phone profile QR: %w", err)
	}

	updated := *baseProf
	updated.PhoneCert = newCertRaw
	updated.PhoneCertVersion = newCert.Version()
	updated.PhoneKey = slices.Clone(newPriv)
	updated.Curve = curve

	if issuerPEM := strings.TrimSpace(resp.IssuerCertPEM); issuerPEM != "" {
		issuerCert, restIssuer, err := cert.UnmarshalCertificateFromPEM([]byte(issuerPEM))
		if err != nil || len(bytes.TrimSpace(restIssuer)) > 0 {
			return fmt.Errorf("parse renewed issuer certificate: %w", err)
		}
		issuerRaw, err := issuerCert.Marshal()
		if err != nil {
			return fmt.Errorf("marshal renewed issuer certificate: %w", err)
		}
		updated.IssuerCert = issuerRaw
		updated.IssuerCertVersion = issuerCert.Version()
	}

	newQR, err := nebula.EncodePhoneProfileQR(&updated)
	if err != nil {
		return fmt.Errorf("encode updated phone profile QR: %w", err)
	}

	// Always trust the CA-signed certificate's NotAfter over unauthenticated JSON metadata.
	notAfter := newCert.NotAfter().UTC()

	r.mu.Lock()
	r.qrPayload = newQR
	r.profile = &updated
	r.currentCertPEM = string(newCertPEMBytes)
	r.certNotAfter = notAfter
	r.lastLocalErr = ""
	r.mu.Unlock()

	if r.multi.cb != nil {
		cb := r.multi.cb
		netID := r.mobileNetID
		epoch := notAfter.Unix()
		r.dispatchCallback(func() {
			cb.OnCertRenewed(netID, newQR, epoch)
		})
	}
	return nil
}

func (r *netSyncRunner) statusJSON() string {
	r.mu.RLock()
	enabled := r.enabled
	nodeID := r.nodeID
	netID := r.cpNetworkID
	certNotAfter := r.certNotAfter
	exitGroups := cloneControlPlaneExitGroups(r.exitGroups)
	defaultExitGroup := r.defaultExitGroup
	domainRoutes := slices.Clone(r.domainRoutes)
	lastLocalErr := r.lastLocalErr
	r.mu.RUnlock()

	if exitGroups == nil {
		exitGroups = map[string]controlplane.ExitGroup{}
	}
	if domainRoutes == nil {
		domainRoutes = []controlplane.DomainRoute{}
	}

	out := mobileSyncStatusJSON{
		Enabled:          enabled,
		NetworkID:        netID,
		NodeID:           nodeID,
		ExitGroups:       exitGroups,
		DefaultExitGroup: defaultExitGroup,
		DomainRoutes:     domainRoutes,
	}
	if !certNotAfter.IsZero() {
		out.CertNotAfterEpoch = certNotAfter.Unix()
	}

	if r.syncAgent != nil {
		st := r.syncAgent.Status()
		out.Running = st.Running
		out.Revoked = st.Revoked
		out.CurrentRev = st.CurrentRev
		out.LastGoodRev = st.LastGoodRev
		out.PendingApproval = st.PendingApproval
		out.PendingRev = st.PendingRev
		out.LastRollbackReason = st.LastRollbackReason
		out.LastError = st.LastError
		if !st.LastSyncAt.IsZero() {
			out.LastAckEpoch = st.LastSyncAt.Unix()
		}
	}
	if out.LastError == "" && r.renewalAgent != nil {
		rst := r.renewalAgent.Status()
		if rst.LastError != "" {
			out.LastError = rst.LastError
		}
	}
	if out.LastError == "" && lastLocalErr != "" {
		out.LastError = lastLocalErr
	}

	raw, err := json.Marshal(out)
	if err != nil {
		return defaultSyncStatusJSON()
	}
	return string(raw)
}

func buildBundleSummaryJSON(bundle *controlplane.SignedConfigBundle, appliedAt int64, restartRecommended bool) string {
	exitGroups := cloneControlPlaneExitGroups(bundle.Hot.ExitGroups)
	if exitGroups == nil {
		exitGroups = map[string]controlplane.ExitGroup{}
	}
	exits := slices.Clone(bundle.Hot.Exits)
	if exits == nil {
		exits = []string{}
	}
	lhs := cloneLighthouseEndpoints(bundle.Hot.Lighthouses)
	if lhs == nil {
		lhs = []controlplane.LighthouseEndpoint{}
	}
	routes := slices.Clone(bundle.Hot.DomainRoutes)
	if routes == nil {
		routes = []controlplane.DomainRoute{}
	}
	routeSets := cloneRouteSetRefs(bundle.Hot.RouteSets)
	if routeSets == nil {
		routeSets = []controlplane.RouteSetRef{}
	}
	summary := syncBundleSummaryJSON{
		Rev:                bundle.Rev,
		NetworkID:          bundle.NetworkID,
		NodeID:             bundle.NodeID,
		ExitGroups:         exitGroups,
		DefaultExitGroup:   bundle.Hot.DefaultExitGroup,
		DefaultAction:      bundle.Hot.DefaultAction,
		Exits:              exits,
		Lighthouses:        lhs,
		DomainRoutes:       routes,
		RouteSets:          routeSets,
		DNSHostCount:       len(bundle.Hot.DNSHosts),
		AppliedAt:          appliedAt,
		RestartRecommended: restartRecommended,
	}
	raw, _ := json.Marshal(summary)
	return string(raw)
}

func cloneControlPlaneExitGroups(in map[string]controlplane.ExitGroup) map[string]controlplane.ExitGroup {
	if in == nil {
		return nil
	}
	out := make(map[string]controlplane.ExitGroup, len(in))
	for k, v := range in {
		exits := slices.Clone(v.Exits)
		if exits == nil {
			exits = []string{}
		}
		out[k] = controlplane.ExitGroup{
			Label: v.Label,
			Exits: exits,
		}
	}
	return out
}

func cloneRouteSetRefs(in []controlplane.RouteSetRef) []controlplane.RouteSetRef {
	if in == nil {
		return nil
	}
	out := make([]controlplane.RouteSetRef, len(in))
	for i, ref := range in {
		ref.Countries = slices.Clone(ref.Countries)
		ref.Via = slices.Clone(ref.Via)
		out[i] = ref
	}
	return out
}

func cloneLighthouseEndpoints(in []controlplane.LighthouseEndpoint) []controlplane.LighthouseEndpoint {
	if len(in) == 0 {
		return nil
	}
	out := make([]controlplane.LighthouseEndpoint, len(in))
	for i, lh := range in {
		out[i] = controlplane.LighthouseEndpoint{
			VPNIP: lh.VPNIP,
			Addrs: slices.Clone(lh.Addrs),
		}
	}
	return out
}

func parseSyncBridgeConfigJSON(rawJSON string) (syncBridgeConfigJSON, error) {
	var cfg syncBridgeConfigJSON
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return cfg, errors.New("sync config JSON must not be empty")
	}
	if len(trimmed) > maxSyncConfigBodyBytes {
		return cfg, errors.New("sync config JSON exceeds maximum allowed size")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("invalid sync config JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return cfg, errors.New("invalid sync config JSON: unexpected trailing data")
	}
	return cfg, nil
}

// --- Mesh-routed gVisor HTTP client ---

type meshHTTPPortSlot struct {
	active     atomic.Bool
	mu         sync.RWMutex
	remoteIP4  [4]byte
	remotePort uint16
}

type meshHTTPPortPool struct {
	slots   [meshHTTPPortCount]meshHTTPPortSlot
	closed  atomic.Bool
	mu      sync.Mutex
	nextIdx int
}

func (p *meshHTTPPortPool) alloc(remoteIP4 [4]byte, remotePort uint16) (uint16, bool) {
	if p == nil || p.closed.Load() {
		return 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := 0; i < meshHTTPPortCount; i++ {
		idx := (p.nextIdx + i) % meshHTTPPortCount
		slot := &p.slots[idx]
		if !slot.active.Load() {
			slot.mu.Lock()
			slot.remoteIP4 = remoteIP4
			slot.remotePort = remotePort
			slot.active.Store(true)
			slot.mu.Unlock()
			p.nextIdx = (idx + 1) % meshHTTPPortCount
			return uint16(meshHTTPPortMin + idx), true
		}
	}
	return 0, false
}

func (p *meshHTTPPortPool) release(port uint16) {
	if p == nil || port < meshHTTPPortMin || port > meshHTTPPortMax {
		return
	}
	slot := &p.slots[int(port-meshHTTPPortMin)]
	slot.mu.Lock()
	slot.active.Store(false)
	slot.remoteIP4 = [4]byte{}
	slot.remotePort = 0
	slot.mu.Unlock()
}

func (p *meshHTTPPortPool) matches(dstIP4, expectedVPNIP4 [4]byte, proto uint8, srcIP4 [4]byte, srcPort, dstPort uint16) bool {
	if p == nil || proto != ipProtoTCP || dstIP4 != expectedVPNIP4 || dstPort < meshHTTPPortMin || dstPort > meshHTTPPortMax {
		return false
	}
	slot := &p.slots[int(dstPort-meshHTTPPortMin)]
	if !slot.active.Load() {
		return false
	}
	slot.mu.RLock()
	ok := slot.active.Load() && slot.remoteIP4 == srcIP4 && slot.remotePort == srcPort
	slot.mu.RUnlock()
	return ok
}

type mobileMeshHTTPClient struct {
	netID      string
	vpnIP      netip.Addr
	vpnIP4     [4]byte
	memDev     *memDevice
	ports      meshHTTPPortPool
	stackMu    sync.RWMutex
	gvStack    *stack.Stack
	gvEp       *channel.Endpoint
	transport  *http.Transport
	httpClient *http.Client

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newMobileMeshHTTPClient(mn *muxNetwork, timeout time.Duration) (*mobileMeshHTTPClient, error) {
	if mn == nil || mn.memDev == nil || !mn.vpnIP.IsValid() || !mn.vpnIP.Is4() {
		return nil, errors.New("network lacks memDevice or IPv4 VPN address for mesh HTTP transport")
	}
	if timeout <= 0 {
		timeout = mobileSyncHTTPTimeout
	}

	const nicID = tcpip.NICID(1)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{gvipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{gvtcp.NewProtocol},
	})
	ep := channel.New(gvisorLinkQueueSize, defaultMobileMTU, "")
	if tcErr := s.CreateNIC(nicID, ep); tcErr != nil {
		ep.Close()
		s.Close()
		return nil, fmt.Errorf("sync mesh gvisor create NIC: %s", tcErr)
	}
	vpnAddr := tcpip.AddrFrom4(mn.vpnIP4)
	if tcErr := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          gvipv4.ProtocolNumber,
		AddressWithPrefix: vpnAddr.WithPrefix(),
	}, stack.AddressProperties{}); tcErr != nil {
		ep.Close()
		s.Close()
		return nil, fmt.Errorf("sync mesh gvisor add address: %s", tcErr)
	}
	v4Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom("\x00\x00\x00\x00"))
	s.SetRouteTable([]tcpip.Route{{Destination: v4Sub, NIC: nicID}})

	ctx, cancel := context.WithCancel(context.Background())
	mc := &mobileMeshHTTPClient{
		netID:   mn.id,
		vpnIP:   mn.vpnIP.Unmap(),
		vpnIP4:  mn.vpnIP4,
		memDev:  mn.memDev,
		gvStack: s,
		gvEp:    ep,
		ctx:     ctx,
		cancel:  cancel,
	}

	mc.wg.Add(1)
	go func() {
		defer mc.wg.Done()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := bytes.Clone(v.AsSlice())
			v.Release()
			pkt.DecRef()
			if !injectToNebulaWithBackoff(ctx, mn.memDev, raw) {
				return
			}
		}
	}()

	tr := &http.Transport{
		DialContext:           mc.dialContext,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     false,
	}
	mc.transport = tr
	mc.httpClient = &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	return mc, nil
}

func (mc *mobileMeshHTTPClient) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if mc == nil || mc.ports.closed.Load() {
		return nil, errors.New("mesh HTTP client is closed")
	}
	switch network {
	case "tcp", "tcp4", "":
	default:
		return nil, fmt.Errorf("unsupported mesh HTTP network %q", network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port64 == 0 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	remoteIP, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || !remoteIP.Unmap().Is4() || remoteIP.Unmap().IsUnspecified() {
		return nil, fmt.Errorf("control plane host %q must be a valid IPv4 mesh address", host)
	}
	remoteIP4 := remoteIP.Unmap().As4()
	remotePort := uint16(port64)

	localPort, ok := mc.ports.alloc(remoteIP4, remotePort)
	if !ok {
		return nil, errors.New("exhausted mesh HTTP ephemeral ports")
	}

	const nicID = tcpip.NICID(1)
	laddr := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(mc.vpnIP4), Port: localPort}
	raddr := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(remoteIP4), Port: remotePort}

	dialCtx, cancel := context.WithCancel(ctx)
	stopWatch := context.AfterFunc(mc.ctx, cancel)
	defer func() {
		stopWatch()
		cancel()
	}()

	mc.stackMu.RLock()
	if mc.ports.closed.Load() || mc.gvStack == nil {
		mc.stackMu.RUnlock()
		mc.ports.release(localPort)
		return nil, errors.New("mesh HTTP client is closed")
	}
	conn, err := gonet.DialTCPWithBind(dialCtx, mc.gvStack, laddr, raddr, gvipv4.ProtocolNumber)
	mc.stackMu.RUnlock()
	if err != nil {
		mc.ports.release(localPort)
		return nil, err
	}
	return &meshPortBoundConn{
		Conn: conn,
		onClose: func() {
			mc.ports.release(localPort)
		},
	}, nil
}

type meshPortBoundConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *meshPortBoundConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (mc *mobileMeshHTTPClient) maybeInterceptFromNebula(pkt []byte) bool {
	if mc == nil || mc.ports.closed.Load() || len(pkt) < ipv4MinHeaderLen || pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0f) << 2
	if ihl < ipv4MinHeaderLen || len(pkt) < ihl+4 {
		return false
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return false
	}
	if pkt[9] != ipProtoTCP {
		return false
	}
	var srcIP4, dstIP4 [4]byte
	copy(srcIP4[:], pkt[12:16])
	copy(dstIP4[:], pkt[16:20])
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if !mc.ports.matches(dstIP4, mc.vpnIP4, ipProtoTCP, srcIP4, srcPort, dstPort) {
		return false
	}

	mc.stackMu.RLock()
	defer mc.stackMu.RUnlock()
	if mc.ports.closed.Load() || mc.gvEp == nil {
		return false
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(bytes.Clone(pkt)),
	})
	mc.gvEp.InjectInbound(gvheader.IPv4ProtocolNumber, pb)
	pb.DecRef()
	return true
}

func (mc *mobileMeshHTTPClient) Close() error {
	if mc == nil {
		return nil
	}
	mc.closeOnce.Do(func() {
		mc.ports.closed.Store(true)
		if mc.cancel != nil {
			mc.cancel()
		}
		if mc.transport != nil {
			mc.transport.CloseIdleConnections()
		}

		mc.stackMu.Lock()
		ep := mc.gvEp
		s := mc.gvStack
		mc.gvEp = nil
		mc.gvStack = nil
		mc.stackMu.Unlock()

		if ep != nil {
			ep.Close()
		}
		if s != nil {
			s.Close()
			s.Wait()
		}
		mc.wg.Wait()
	})
	return nil
}

// --- Local keypair generation & constant-time proof-of-possession signing ---

func generateMobileRenewalKeyPair(curve cert.Curve) (pubPEM, privPEM string, err error) {
	pub, priv, err := cert.GenerateKeypair(curve)
	if err != nil {
		return "", "", fmt.Errorf("generate %s keypair: %w", curve.String(), err)
	}
	pubRaw := cert.MarshalPublicKeyToPEM(curve, pub)
	privRaw := cert.MarshalPrivateKeyToPEM(curve, priv)
	if len(pubRaw) == 0 || len(privRaw) == 0 {
		return "", "", fmt.Errorf("marshal %s keypair PEM failed", curve.String())
	}
	return string(pubRaw), string(privRaw), nil
}

func signP256Proof(privBytes, payload []byte) ([]byte, error) {
	if len(privBytes) != 32 {
		return nil, fmt.Errorf("invalid P256 private key size %d", len(privBytes))
	}
	curve := elliptic.P256()
	d := new(big.Int).SetBytes(privBytes)
	if d.Sign() <= 0 || d.Cmp(curve.Params().N) >= 0 {
		return nil, errors.New("P256 private key out of range")
	}
	x, y := curve.ScalarBaseMult(privBytes)
	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
		D:         d,
	}
	digest := sha256.Sum256(payload)
	return ecdsa.SignASN1(rand.Reader, priv, digest[:])
}

// --- Route-set cold-boot seeding, local overrides, status, and owner GC ---

type mobileRouteSetConfigPayload struct {
	RouteSets     []controlplane.RouteSetRef        `json:"route_sets"`
	DefaultAction string                            `json:"default_action"`
	ExitGroups    map[string]controlplane.ExitGroup `json:"exit_groups"`
}

func parseRouteSetSeedPayload(rawJSON string) (mobileRouteSetConfigPayload, bool, error) {
	var out mobileRouteSetConfigPayload
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return out, false, errors.New("route_set config JSON must not be empty")
	}
	if len(trimmed) > maxSyncConfigBodyBytes {
		return out, false, errors.New("route_set config JSON exceeds maximum allowed size")
	}
	if trimmed[0] != '{' {
		return out, false, errors.New("route_set config JSON must be a JSON object")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &probe); err != nil {
		return out, false, fmt.Errorf("invalid route_set config JSON: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&out); err != nil {
		return out, false, fmt.Errorf("invalid route_set config JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return out, false, errors.New("invalid route_set config JSON: unexpected trailing data")
	}
	_, hasExitGroups := probe["exit_groups"]
	return out, hasExitGroups, nil
}

func parseLocalRouteSetOverridesPayload(rawJSON string) (mobileRouteSetConfigPayload, bool, error) {
	var out mobileRouteSetConfigPayload
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return out, false, errors.New("route_set overrides JSON must not be empty")
	}
	if len(trimmed) > maxSyncConfigBodyBytes {
		return out, false, errors.New("route_set overrides JSON exceeds maximum allowed size")
	}
	switch trimmed[0] {
	case '[':
		var refs []controlplane.RouteSetRef
		dec := json.NewDecoder(strings.NewReader(trimmed))
		if err := dec.Decode(&refs); err != nil {
			return out, false, fmt.Errorf("invalid route_set overrides JSON: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return out, false, errors.New("invalid route_set overrides JSON: unexpected trailing data")
		}
		if refs == nil {
			return out, false, errors.New("route_set overrides JSON must not be null")
		}
		out.RouteSets = refs
		return out, false, nil
	case '{':
		return parseRouteSetSeedPayload(trimmed)
	default:
		return out, false, errors.New("route_set overrides JSON must be an array or object")
	}
}

func parseOwnerIDsArrayJSON(rawJSON string) ([]string, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return nil, errors.New("active owner IDs JSON must not be empty")
	}
	var ids []string
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&ids); err != nil {
		return nil, fmt.Errorf("invalid active owner IDs JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid active owner IDs JSON: unexpected trailing data")
	}
	if ids == nil {
		return nil, errors.New("active owner IDs JSON must be an array")
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if s := strings.TrimSpace(id); s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

func buildMobileStreamHTTPClient(meshClient *mobileMeshHTTPClient, baseHTTPClient *http.Client) *http.Client {
	if meshClient != nil && meshClient.transport != nil {
		tr := meshClient.transport.Clone()
		tr.DialContext = meshClient.dialContext
		tr.ResponseHeaderTimeout = mobileSyncHTTPTimeout
		tr.DisableCompression = true
		return &http.Client{
			Timeout:   0,
			Transport: tr,
		}
	}
	var tr http.RoundTripper
	if baseHTTPClient != nil && baseHTTPClient.Transport != nil {
		if ht, ok := baseHTTPClient.Transport.(*http.Transport); ok {
			cloned := ht.Clone()
			cloned.ResponseHeaderTimeout = mobileSyncHTTPTimeout
			cloned.DisableCompression = true
			tr = cloned
		} else {
			tr = baseHTTPClient.Transport
		}
	} else if def, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := def.Clone()
		cloned.ResponseHeaderTimeout = mobileSyncHTTPTimeout
		cloned.DisableCompression = true
		tr = cloned
	}
	return &http.Client{
		Timeout:   0,
		Transport: tr,
	}
}

func (b *mobileSyncBridge) isControlPlaneSyncEnabled(networkID string) bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	closed := b.closed
	r := b.runners[networkID]
	b.mu.RUnlock()
	return !closed && r != nil && r.enabled && r.syncAgent != nil
}

func (b *mobileSyncBridge) activeRunner(networkID string) *netSyncRunner {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	closed := b.closed
	r := b.runners[networkID]
	b.mu.RUnlock()
	if closed || r == nil || !r.enabled || r.syncAgent == nil {
		return nil
	}
	return r
}

func (b *mobileSyncBridge) recordOfflineVerifyResult(networkID string, manifestRev uint64, stale bool, verifiedPins map[string]string, verifyErr error) {
	b.routeMu.Lock()
	defer b.routeMu.Unlock()

	st := b.ensureRouteStateLocked(networkID)
	if verifyErr != nil {
		st.offlineManifestRev = 0
		st.offlineStale = false
		st.offlineVerifiedAssets = nil
		if errors.Is(verifyErr, os.ErrNotExist) {
			st.offlineErr = ""
		} else {
			st.offlineErr = verifyErr.Error()
		}
		return
	}
	assets := make([]string, 0, len(verifiedPins))
	for name := range verifiedPins {
		assets = append(assets, name)
	}
	sort.Strings(assets)
	st.offlineManifestRev = manifestRev
	st.offlineStale = stale
	st.offlineVerifiedAssets = assets
	st.offlineErr = ""
}

func (b *mobileSyncBridge) ensureRouteStateLocked(networkID string) *netRouteSetState {
	st, ok := b.routeStates[networkID]
	if !ok {
		st = &netRouteSetState{}
		b.routeStates[networkID] = st
	}
	return st
}

func cloneNetRouteSetState(st *netRouteSetState) netRouteSetState {
	if st == nil {
		return netRouteSetState{}
	}
	return netRouteSetState{
		syncedLiveApplied:     st.syncedLiveApplied,
		hasSyncedExitGroups:   st.hasSyncedExitGroups,
		syncedExitGroups:      cloneControlPlaneExitGroups(st.syncedExitGroups),
		syncedRouteSets:       cloneRouteSetRefs(st.syncedRouteSets),
		syncedDefaultAction:   st.syncedDefaultAction,
		hasLocalExitGroups:    st.hasLocalExitGroups,
		localExitGroups:       cloneControlPlaneExitGroups(st.localExitGroups),
		localRouteSets:        cloneRouteSetRefs(st.localRouteSets),
		localDefaultAction:    st.localDefaultAction,
		appliedDefaultAction:  st.appliedDefaultAction,
		offlineManifestRev:    st.offlineManifestRev,
		offlineStale:          st.offlineStale,
		offlineVerifiedAssets: slices.Clone(st.offlineVerifiedAssets),
		offlineErr:            st.offlineErr,
	}
}

func convertControlPlaneExitGroups(in map[string]controlplane.ExitGroup, selfIP netip.Addr) (map[string][]netip.Addr, error) {
	out := make(map[string][]netip.Addr, len(in))
	for rawName, eg := range in {
		name := strings.TrimSpace(rawName)
		addrs := make([]netip.Addr, 0, len(eg.Exits))
		for _, rawIP := range eg.Exits {
			s := strings.TrimSpace(rawIP)
			if s == "" {
				continue
			}
			ip, err := netip.ParseAddr(s)
			if err != nil || !ip.IsValid() {
				return nil, fmt.Errorf("invalid exit_group %q IP %q", name, rawIP)
			}
			ip = ip.Unmap()
			if selfIP.IsValid() && ip == selfIP.Unmap() {
				continue
			}
			addrs = append(addrs, ip)
		}
		out[name] = addrs
	}
	return out, nil
}

func convertRouteSetRefsToExitConfigs(refs []controlplane.RouteSetRef) ([]nebula.ExitRouteSetConfig, error) {
	out := make([]nebula.ExitRouteSetConfig, 0, len(refs))
	for _, ref := range refs {
		var watchInterval time.Duration
		if raw := strings.TrimSpace(ref.WatchInterval); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil {
				return nil, fmt.Errorf("route_set %q invalid watch_interval %q: %w", ref.Name, raw, err)
			}
			watchInterval = d
		}
		var via []netip.Addr
		if len(ref.Via) > 0 {
			via = make([]netip.Addr, 0, len(ref.Via))
			for _, rawIP := range ref.Via {
				ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
				if err != nil {
					return nil, fmt.Errorf("route_set %q invalid via IP %q: %w", ref.Name, rawIP, err)
				}
				via = append(via, ip.Unmap())
			}
		}
		out = append(out, nebula.ExitRouteSetConfig{
			Name:          strings.TrimSpace(ref.Name),
			Type:          strings.TrimSpace(ref.Type),
			Path:          strings.TrimSpace(ref.Path),
			Asset:         strings.TrimSpace(ref.Asset),
			Countries:     slices.Clone(ref.Countries),
			Action:        strings.TrimSpace(ref.Action),
			Via:           via,
			ExitGroup:     strings.TrimSpace(ref.ExitGroup),
			WatchInterval: watchInterval,
			Optional:      ref.Optional,
		})
	}
	return out, nil
}

func mergeRouteSetRefs(localRefs, syncedRefs []controlplane.RouteSetRef) []controlplane.RouteSetRef {
	localNames := make(map[string]struct{}, len(localRefs))
	merged := make([]controlplane.RouteSetRef, 0, len(localRefs)+len(syncedRefs))
	for _, ref := range localRefs {
		if name := strings.TrimSpace(ref.Name); name != "" {
			localNames[name] = struct{}{}
		}
		merged = append(merged, ref)
	}
	for _, ref := range syncedRefs {
		if name := strings.TrimSpace(ref.Name); name != "" {
			if _, overridden := localNames[name]; overridden {
				continue
			}
		}
		merged = append(merged, ref)
	}
	return merged
}

func (b *mobileSyncBridge) applyMergedRouteStateLocked(mn *muxNetwork, next *netRouteSetState) error {
	if mn == nil || mn.ctrl == nil {
		return nil
	}
	var update nebula.ExitClientUpdate

	if next.hasSyncedExitGroups || next.hasLocalExitGroups {
		mergedCPGroups := make(map[string]controlplane.ExitGroup, len(next.syncedExitGroups)+len(next.localExitGroups))
		for k, v := range next.syncedExitGroups {
			mergedCPGroups[k] = v
		}
		for k, v := range next.localExitGroups {
			mergedCPGroups[k] = v
		}
		exitGroups, err := convertControlPlaneExitGroups(mergedCPGroups, mn.vpnIP)
		if err != nil {
			return err
		}
		update.ExitGroups = &exitGroups
	}

	mergedRefs := mergeRouteSetRefs(next.localRouteSets, next.syncedRouteSets)
	exitRouteSets, err := convertRouteSetRefsToExitConfigs(mergedRefs)
	if err != nil {
		return err
	}
	update.RouteSets = &exitRouteSets

	effAction := strings.TrimSpace(next.localDefaultAction)
	if effAction == "" {
		effAction = strings.TrimSpace(next.syncedDefaultAction)
	}
	if effAction != "" {
		update.DefaultAction = &effAction
		next.appliedDefaultAction = true
	} else if next.appliedDefaultAction {
		defaultOn := true
		update.DefaultEnabled = &defaultOn
		next.appliedDefaultAction = false
	}

	return mn.ctrl.ConfigureExitClient(update)
}

func (b *mobileSyncBridge) referencedAssetsFor(networkID string) []string {
	if b == nil || b.multi == nil {
		return nil
	}
	mn := b.multi.networkByID(strings.TrimSpace(networkID))
	if mn == nil || mn.ctrl == nil {
		return nil
	}
	snap, ok := mn.ctrl.ExitClientSnapshot()
	if !ok || len(snap.RouteSets) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	for _, rs := range snap.RouteSets {
		if asset := strings.TrimSpace(rs.Asset); asset != "" {
			seen[asset] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for asset := range seen {
		out = append(out, asset)
	}
	sort.Strings(out)
	return out
}

func (b *mobileSyncBridge) seedSyncedRouteSets(networkID string, configJSON string) error {
	netID := strings.TrimSpace(networkID)
	mn := b.multi.networkByID(netID)
	if mn == nil || mn.ctrl == nil {
		return fmt.Errorf("unknown network %q", networkID)
	}

	payload, hasExitGroups, err := parseRouteSetSeedPayload(configJSON)
	if err != nil {
		return err
	}

	b.routeMu.Lock()
	defer b.routeMu.Unlock()

	cur := b.ensureRouteStateLocked(netID)
	if cur.syncedLiveApplied {
		return nil
	}

	next := cloneNetRouteSetState(cur)
	next.syncedRouteSets = cloneRouteSetRefs(payload.RouteSets)
	next.syncedDefaultAction = strings.TrimSpace(payload.DefaultAction)
	if hasExitGroups {
		next.hasSyncedExitGroups = true
		next.syncedExitGroups = cloneControlPlaneExitGroups(payload.ExitGroups)
	}

	if err := b.applyMergedRouteStateLocked(mn, &next); err != nil {
		return err
	}
	b.routeStates[netID] = &next
	return nil
}

func (b *mobileSyncBridge) setLocalRouteSetOverrides(networkID string, overridesJSON string) error {
	netID := strings.TrimSpace(networkID)
	mn := b.multi.networkByID(netID)
	if mn == nil || mn.ctrl == nil {
		return fmt.Errorf("unknown network %q", networkID)
	}

	payload, hasExitGroups, err := parseLocalRouteSetOverridesPayload(overridesJSON)
	if err != nil {
		return err
	}

	cpEnabled := b.isControlPlaneSyncEnabled(netID)
	if !cpEnabled {
		for _, rs := range payload.RouteSets {
			if strings.TrimSpace(rs.Asset) != "" {
				return fmt.Errorf("route_set %q: asset-backed local overrides are disallowed when control plane sync is disabled", rs.Name)
			}
		}
	}

	b.routeMu.Lock()
	if !b.isControlPlaneSyncEnabled(netID) {
		for _, rs := range payload.RouteSets {
			if strings.TrimSpace(rs.Asset) != "" {
				b.routeMu.Unlock()
				return fmt.Errorf("route_set %q: asset-backed local overrides are disallowed when control plane sync is disabled", rs.Name)
			}
		}
	}
	cur := b.ensureRouteStateLocked(netID)
	next := cloneNetRouteSetState(cur)
	next.localRouteSets = cloneRouteSetRefs(payload.RouteSets)
	next.localDefaultAction = strings.TrimSpace(payload.DefaultAction)
	if hasExitGroups {
		next.hasLocalExitGroups = true
		next.localExitGroups = cloneControlPlaneExitGroups(payload.ExitGroups)
	}
	if err := b.applyMergedRouteStateLocked(mn, &next); err != nil {
		b.routeMu.Unlock()
		return err
	}
	b.routeStates[netID] = &next
	b.routeMu.Unlock()

	mn.ctrl.ReloadRouteSets()
	if r := b.activeRunner(netID); r != nil && r.syncAgent != nil {
		r.syncAgent.TriggerAssetReconcile()
	}
	return nil
}

func (b *mobileSyncBridge) applySyncedBundleRouteState(mn *muxNetwork, bundle *controlplane.SignedConfigBundle) error {
	if mn == nil || bundle == nil {
		return nil
	}
	b.routeMu.Lock()
	defer b.routeMu.Unlock()

	cur := b.ensureRouteStateLocked(mn.id)
	next := cloneNetRouteSetState(cur)
	next.syncedLiveApplied = true
	next.syncedRouteSets = cloneRouteSetRefs(bundle.Hot.RouteSets)
	next.syncedDefaultAction = strings.TrimSpace(bundle.Hot.DefaultAction)
	if bundle.Hot.ExitGroups != nil {
		next.hasSyncedExitGroups = true
		next.syncedExitGroups = cloneControlPlaneExitGroups(bundle.Hot.ExitGroups)
	} else {
		next.syncedExitGroups = nil
	}

	if err := b.applyMergedRouteStateLocked(mn, &next); err != nil {
		return err
	}
	b.routeStates[mn.id] = &next
	return nil
}

func (b *mobileSyncBridge) clearSyncedRouteSets(mn *muxNetwork) error {
	if mn == nil {
		return nil
	}
	b.routeMu.Lock()
	cur := b.ensureRouteStateLocked(mn.id)
	next := cloneNetRouteSetState(cur)
	next.syncedLiveApplied = false
	next.syncedRouteSets = nil
	next.syncedDefaultAction = ""
	next.syncedExitGroups = nil
	next.offlineManifestRev = 0
	next.offlineStale = false
	next.offlineVerifiedAssets = nil
	next.offlineErr = ""

	if len(next.localRouteSets) > 0 {
		kept := make([]controlplane.RouteSetRef, 0, len(next.localRouteSets))
		for _, rs := range next.localRouteSets {
			if strings.TrimSpace(rs.Asset) == "" {
				kept = append(kept, rs)
			}
		}
		next.localRouteSets = kept
	}

	if len(next.localExitGroups) > 0 {
		validEG := make(map[string]struct{}, len(next.localExitGroups))
		for name := range next.localExitGroups {
			if strings.TrimSpace(name) != "" {
				validEG[name] = struct{}{}
			}
		}
		keptRS := make([]controlplane.RouteSetRef, 0, len(next.localRouteSets))
		for _, rs := range next.localRouteSets {
			eg := strings.TrimSpace(rs.ExitGroup)
			if eg == "" {
				keptRS = append(keptRS, rs)
				continue
			}
			if _, ok := validEG[eg]; ok {
				keptRS = append(keptRS, rs)
			}
		}
		next.localRouteSets = keptRS
	}

	if err := b.applyMergedRouteStateLocked(mn, &next); err != nil {
		b.routeMu.Unlock()
		return err
	}
	b.routeStates[mn.id] = &next
	b.routeMu.Unlock()

	if mn.ctrl != nil {
		mn.ctrl.ReloadRouteSets()
	}
	return nil
}

func (b *mobileSyncBridge) removeRouteSetOwner(ownerID string) error {
	id := strings.TrimSpace(ownerID)
	if id == "" {
		return errors.New("owner_id must not be empty")
	}

	b.configMu.Lock()
	defer b.configMu.Unlock()

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("sync bridge is closed")
	}
	prev := b.runners[id]
	if prev != nil {
		delete(b.runners, id)
	}
	b.mu.Unlock()

	if prev != nil {
		_ = prev.Close()
	}

	if mn := b.multi.networkByID(id); mn != nil {
		if err := b.clearSyncedRouteSets(mn); err != nil {
			return err
		}
	} else {
		b.routeMu.Lock()
		delete(b.routeStates, id)
		b.routeMu.Unlock()
	}

	if b.multi != nil && b.multi.blobStore != nil {
		return b.multi.blobStore.RemoveOwner(id)
	}
	return nil
}

func (b *mobileSyncBridge) pruneRouteSetOwners(activeIDsJSON string) error {
	activeIDs, err := parseOwnerIDsArrayJSON(activeIDsJSON)
	if err != nil {
		return err
	}

	b.configMu.Lock()
	defer b.configMu.Unlock()

	activeSet := make(map[string]struct{}, len(activeIDs))
	for _, id := range activeIDs {
		activeSet[id] = struct{}{}
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("sync bridge is closed")
	}
	var toStop []*netSyncRunner
	var stoppedIDs []string
	for id, r := range b.runners {
		if _, ok := activeSet[id]; !ok {
			toStop = append(toStop, r)
			stoppedIDs = append(stoppedIDs, id)
			delete(b.runners, id)
		}
	}
	b.mu.Unlock()

	b.routeMu.Lock()
	for id := range b.routeStates {
		if _, ok := activeSet[id]; !ok {
			found := false
			for _, sid := range stoppedIDs {
				if sid == id {
					found = true
					break
				}
			}
			if !found {
				stoppedIDs = append(stoppedIDs, id)
			}
		}
	}
	b.routeMu.Unlock()

	for _, r := range toStop {
		_ = r.Close()
	}
	for _, id := range stoppedIDs {
		if mn := b.multi.networkByID(id); mn != nil {
			if err := b.clearSyncedRouteSets(mn); err != nil {
				return err
			}
		} else {
			b.routeMu.Lock()
			delete(b.routeStates, id)
			b.routeMu.Unlock()
		}
	}

	if b.multi != nil && b.multi.blobStore != nil {
		return b.multi.blobStore.PruneOwners(activeIDs)
	}
	return nil
}

func (b *mobileSyncBridge) routeSetStatusJSON(networkID string) string {
	id := strings.TrimSpace(networkID)
	out := mobileRouteSetStatusJSON{
		NetworkID:         id,
		BlockingRouteSets: []string{},
		RouteSets:         []mobileRouteSetSummaryJSON{},
		VerifiedAssets:    []string{},
	}
	if b == nil || b.multi == nil || id == "" {
		raw, _ := json.Marshal(out)
		return string(raw)
	}

	if mn := b.multi.networkByID(id); mn != nil && mn.ctrl != nil {
		if snap, ok := mn.ctrl.ExitClientSnapshot(); ok {
			out.PendingSync = snap.PendingSync
			out.DirectSuppressed = snap.DirectSuppressed
			out.DefaultAction = snap.DefaultAction
			if len(snap.BlockingRouteSets) > 0 {
				out.BlockingRouteSets = slices.Clone(snap.BlockingRouteSets)
			}
			if len(snap.RouteSets) > 0 {
				out.RouteSets = make([]mobileRouteSetSummaryJSON, 0, len(snap.RouteSets))
				for _, rs := range snap.RouteSets {
					var via []string
					if len(rs.Via) > 0 {
						via = make([]string, 0, len(rs.Via))
						for _, ip := range rs.Via {
							via = append(via, ip.String())
						}
					}
					out.RouteSets = append(out.RouteSets, mobileRouteSetSummaryJSON{
						Name:      rs.Name,
						Type:      rs.Type,
						Action:    rs.Action,
						Path:      rs.Path,
						Asset:     rs.Asset,
						Countries: slices.Clone(rs.Countries),
						Via:       via,
						ExitGroup: rs.ExitGroup,
						Optional:  rs.Optional,
					})
				}
			}
		}
	}

	b.routeMu.Lock()
	var offlineRev uint64
	var offlineStale bool
	var offlineAssets []string
	var offlineErr string
	if st := b.routeStates[id]; st != nil {
		offlineRev = st.offlineManifestRev
		offlineStale = st.offlineStale
		offlineAssets = slices.Clone(st.offlineVerifiedAssets)
		offlineErr = st.offlineErr
	}
	b.routeMu.Unlock()

	if r := b.activeRunner(id); r != nil && r.syncAgent != nil {
		rsSync := r.syncAgent.RouteSetSyncStatus()
		if rsSync.ManifestRev > 0 || !rsSync.LastSyncAt.IsZero() || rsSync.LastError != "" {
			out.ManifestRev = rsSync.ManifestRev
			out.Stale = rsSync.Stale
			out.LastSyncAt = rsSync.LastSyncAt
			out.LastError = rsSync.LastError
			if len(rsSync.VerifiedAssets) > 0 {
				out.VerifiedAssets = slices.Clone(rsSync.VerifiedAssets)
			}
		} else {
			out.ManifestRev = offlineRev
			out.Stale = offlineStale
			out.LastError = offlineErr
			if len(offlineAssets) > 0 {
				out.VerifiedAssets = offlineAssets
			}
		}
	} else {
		out.ManifestRev = offlineRev
		out.Stale = offlineStale
		out.LastError = offlineErr
		if len(offlineAssets) > 0 {
			out.VerifiedAssets = offlineAssets
		}
	}

	raw, err := json.Marshal(out)
	if err != nil {
		return defaultRouteSetStatusJSON(id)
	}
	return string(raw)
}
