package controlplane

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSyncAgentMultiURLFailoverAndMultiKey(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	topo, err := store.Load()
	if err != nil {
		t.Fatalf("load topo: %v", err)
	}
	nodeID := "srv-dc1-1"

	// Backup signing key (key rotation scenario) accepted via ControlPlanePublicKeys.
	backupPub, backupPriv, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	var cp1Down atomic.Bool
	cp1Down.Store(true)
	var cp1Calls, cp2Calls atomic.Int32

	// Primary URL 1 fails with 503 while cp1Down=true.
	cp1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cp1Calls.Add(1)
		if cp1Down.Load() {
			http.Error(w, "cp1 unavailable", http.StatusServiceUnavailable)
			return
		}
		srv.AdminHandler().ServeHTTP(w, r)
	}))
	defer cp1.Close()

	// Backup URL 2 serves bundles signed by backupPriv (proving multi-key + failover).
	cp2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cp2Calls.Add(1)
		if r.URL.Path == "/api/cp/sync/bundle" {
			if r.URL.Query().Get("current_rev") == "1" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			compiled, cErr := CompileNode(topo, nodeID, CompileOptions{
				SigningKey: backupPriv,
				IssuedAt:   time.Now().UTC(),
			})
			if cErr != nil {
				http.Error(w, cErr.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(compiled.Bundle)
			return
		}
		srv.AdminHandler().ServeHTTP(w, r)
	}))
	defer cp2.Close()

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	seedNodeConfigOnDisk(t, store, nodeID, configPath)

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = cp1.URL
	cfg.ControlPlaneURLs = []string{cp1.URL, cp2.URL, cp2.URL} // verify deduplication
	cfg.NetworkID = topo.Network.Name
	cfg.NodeID = nodeID
	cfg.ControlPlanePubKey = srv.PublicKey()
	cfg.ControlPlanePublicKeys = []ed25519.PublicKey{backupPub}
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.Now = func() time.Time { return now }

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}

	res, err := agent.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce failover: %v", err)
	}
	if res.Action != SyncActionHotReloaded || res.Rev != 1 {
		t.Fatalf("unexpected PollOnce result: %+v", res)
	}
	if got := agent.ActiveControlPlaneURL(); got != cp2.URL {
		t.Fatalf("ActiveControlPlaneURL=%q, want %q", got, cp2.URL)
	}

	// Subsequent poll sticks to healthy cp2 and skips cooled-down cp1.
	prevCP1 := cp1Calls.Load()
	res2, err := agent.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce second poll: %v", err)
	}
	if res2.Action != SyncActionNoChange {
		t.Fatalf("expected no_change, got %+v", res2)
	}
	if cp1Calls.Load() != prevCP1 {
		t.Fatalf("expected cooled-down cp1 to be skipped, calls grew %d -> %d", prevCP1, cp1Calls.Load())
	}
}

func TestSyncAgentChannel3RuntimePolicyAndTelemetry(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	topo, err := store.Load()
	if err != nil {
		t.Fatalf("load topo: %v", err)
	}
	nodeID := "srv-dc1-1"

	// Push RuntimePolicy via topology update (rev 2).
	nodeIdx := -1
	for i, n := range topo.Nodes {
		if n.ID == nodeID {
			nodeIdx = i
			break
		}
	}
	if nodeIdx < 0 {
		t.Fatalf("node %q not found", nodeID)
	}
	topo.Nodes[nodeIdx].RuntimePolicy = &RuntimePolicy{
		PolicyRev:      42,
		DefaultAction:  "exit",
		RoutingProfile: "full-tunnel",
		ForceApply:     true,
	}
	if _, err := store.Save(topo); err != nil {
		t.Fatalf("save topo: %v", err)
	}

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	seedNodeConfigOnDisk(t, store, nodeID, configPath)

	var appliedPolicy atomic.Pointer[RuntimePolicy]
	var restartCount atomic.Int32
	vpnEnabled := true
	killswitch := true

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = ts.URL
	cfg.NetworkID = topo.Network.Name
	cfg.NodeID = nodeID
	cfg.ControlPlanePubKey = srv.PublicKey()
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.BinaryVersion = "1.15.0"
	cfg.ApplyRuntimePolicy = func(policy *RuntimePolicy) error {
		appliedPolicy.Store(policy)
		return nil
	}
	cfg.RuntimeTelemetry = func() SyncRuntimeTelemetry {
		return SyncRuntimeTelemetry{
			PolicyRev:     42,
			VPNEnabled:    &vpnEnabled,
			ActiveExit:    "exit-1",
			DefaultAction: "exit",
			Killswitch:    &killswitch,
		}
	}
	cfg.RestartApply = func(_ context.Context, _ *SignedConfigBundle, _ string) error {
		restartCount.Add(1)
		return nil
	}

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}

	res, err := agent.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if res.Action != SyncActionHotReloaded || restartCount.Load() != 0 {
		t.Fatalf("expected hot reload with 0 restarts, got action=%s restarts=%d", res.Action, restartCount.Load())
	}
	pol := appliedPolicy.Load()
	if pol == nil || pol.PolicyRev != 42 || pol.DefaultAction != "exit" {
		t.Fatalf("expected ApplyRuntimePolicy(rev=42, exit), got %+v", pol)
	}

	// Verify expanded telemetry reached server fleet status via /api/cp/sync/ack.
	fn := fetchFleetNode(t, srv, nodeID)
	if fn.PolicyRev != 42 || fn.ActiveExit != "exit-1" || fn.DefaultAction != "exit" {
		t.Fatalf("unexpected fleet telemetry: %+v", fn)
	}
	if fn.VPNEnabled == nil || !*fn.VPNEnabled || fn.Killswitch == nil || !*fn.Killswitch {
		t.Fatalf("expected VPNEnabled=true and Killswitch=true in fleet telemetry, got %+v", fn)
	}

	// Verify ApplyRuntimePolicy error is recorded cleanly without advancing CurrentRev.
	topo.Nodes[nodeIdx].RuntimePolicy.PolicyRev = 43
	if _, err := store.Save(topo); err != nil {
		t.Fatalf("save topo rev 3: %v", err)
	}
	cfgErr := cfg
	cfgErr.ApplyRuntimePolicy = func(_ *RuntimePolicy) error {
		return errors.New("policy apply rejected")
	}
	agentErr, err := NewSyncAgent(cfgErr)
	if err != nil {
		t.Fatalf("NewSyncAgent err case: %v", err)
	}
	if _, err := agentErr.PollOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "policy apply rejected") {
		t.Fatalf("expected ApplyRuntimePolicy error, got %v", err)
	}
	if st := agentErr.Status(); !strings.Contains(st.LastError, "policy apply rejected") || st.CurrentRev != 2 {
		t.Fatalf("expected recorded error and CurrentRev=2, got %+v", st)
	}
}

func TestSyncAgentChannel1BinaryUpdateAndDMSLifecycle(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	topo, err := store.Load()
	if err != nil {
		t.Fatalf("load topo: %v", err)
	}
	nodeID := "srv-dc1-1"

	oldBytes := []byte("dabula-v1.0.0")
	v2Bytes := []byte("dabula-v2.0.0-new")
	v2SHA := sha256HexBytes(v2Bytes)
	v3Bytes := []byte("dabula-v3.0.0-fixed")
	v3SHA := sha256HexBytes(v3Bytes)

	var serveBytes atomic.Value
	serveBytes.Store(v2Bytes)
	var serveVersion atomic.Value
	serveVersion.Store("2.0.0")
	var serveSHA atomic.Value
	serveSHA.Store(v2SHA)
	var cpHealthy atomic.Bool
	cpHealthy.Store(true)

	serveBundleWithTarget := func(w http.ResponseWriter, r *http.Request) {
		curRev := r.URL.Query().Get("current_rev")
		curTopo, lErr := store.Load()
		if lErr != nil {
			http.Error(w, lErr.Error(), http.StatusInternalServerError)
			return
		}
		if curRev == "1" && curTopo.Rev == 1 {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if curRev == "2" && curTopo.Rev == 2 {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		compiled, cErr := CompileNode(curTopo, nodeID, CompileOptions{
			SigningKey: srvSigningKeyForTest(t, srv),
			IssuedAt:   time.Now().UTC(),
		})
		if cErr != nil {
			http.Error(w, cErr.Error(), http.StatusInternalServerError)
			return
		}
		compiled.Bundle.BinaryTarget = &BinaryTarget{
			Version: serveVersion.Load().(string),
			SHA256:  serveSHA.Load().(string),
			URL:     "/api/cp/sync/bin/linux/amd64",
		}
		if signErr := compiled.Bundle.Sign(srvSigningKeyForTest(t, srv)); signErr != nil {
			http.Error(w, signErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(compiled.Bundle)
	}

	// URL 1 returns 502 on binary download to test multi-URL failover on binary download too!
	cp1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !cpHealthy.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/api/cp/sync/bundle" {
			serveBundleWithTarget(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/cp/sync/bin/") {
			http.Error(w, "mirror temporary error", http.StatusBadGateway)
			return
		}
		srv.AdminHandler().ServeHTTP(w, r)
	}))
	defer cp1.Close()

	cp2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !cpHealthy.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/api/cp/sync/bundle" {
			serveBundleWithTarget(w, r)
			return
		}
		if r.URL.Path == "/api/cp/sync/bin/linux/amd64" {
			payload := serveBytes.Load().([]byte)
			w.Header().Set("X-Dabula-SHA256", sha256HexBytes(payload))
			_, _ = w.Write(payload)
			return
		}
		srv.AdminHandler().ServeHTTP(w, r)
	}))
	defer cp2.Close()

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	exePath := filepath.Join(workDir, "dabula")
	seedNodeConfigOnDisk(t, store, nodeID, configPath)
	if err := os.WriteFile(exePath, oldBytes, 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	var restartCalls atomic.Int32
	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = cp1.URL
	cfg.ControlPlaneURLs = []string{cp1.URL, cp2.URL}
	cfg.NetworkID = topo.Network.Name
	cfg.NodeID = nodeID
	cfg.ControlPlanePubKey = srv.PublicKey()
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.BinaryVersion = "1.0.0"
	cfg.AutoUpdateBinary = true
	cfg.BinaryPath = exePath
	cfg.RollbackTimeout = 150 * time.Millisecond
	cfg.ProbeInterval = 20 * time.Millisecond
	cfg.OnRestartRequired = func(_ context.Context, _ string, _ string) error {
		restartCalls.Add(1)
		return ErrRestartInitiated
	}

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}
	agent.binaryUpdater.preflightFn = func(_ context.Context, _, _ string) error { return nil }
	agent.binaryUpdater.prepareFn = func(_ context.Context, p string) error { return os.Chmod(p, 0o755) }

	res, err := agent.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce binary update: %v", err)
	}
	if res.Action != SyncActionRestarted || restartCalls.Load() != 1 {
		t.Fatalf("expected binary restart action, got %+v restarts=%d", res, restartCalls.Load())
	}

	// Simulate healthy boot on v2.0.0: DMS verifies CP contact and clears pending file.
	cfgBoot2 := cfg
	cfgBoot2.BinaryVersion = "2.0.0"
	agent2, err := NewSyncAgent(cfgBoot2)
	if err != nil {
		t.Fatalf("NewSyncAgent boot2: %v", err)
	}
	dmsRes, err := agent2.CheckPendingBinaryRollbackOnStartup(context.Background())
	if err != nil {
		t.Fatalf("CheckPendingBinaryRollbackOnStartup: %v", err)
	}
	if !dmsRes.Pending || !dmsRes.Verified || dmsRes.RolledBack {
		t.Fatalf("expected DMS verified, got %+v", dmsRes)
	}
	fn := fetchFleetNode(t, srv, nodeID)
	if fn.BinaryVersion != "2.0.0" || fn.BinaryUpdateStatus != BinaryStatusVerified {
		t.Fatalf("expected fleet binary_update_status=verified, got %+v", fn)
	}

	// Now test DMS timeout rollback: upgrade 2.0.0 -> 3.0.0, then make CP unreachable on reboot!
	topo.Nodes[0].MTU = 1360 // force rev=2 so bundle is delivered
	if _, err := store.Save(topo); err != nil {
		t.Fatalf("save topo rev 2: %v", err)
	}
	// Reset config on disk to match rev 2 structurally so hot path triggers binary update cleanly.
	seedNodeConfigOnDisk(t, store, nodeID, configPath)
	serveBytes.Store(v3Bytes)
	serveVersion.Store("3.0.0")
	serveSHA.Store(v3SHA)

	agent2.binaryUpdater.preflightFn = func(_ context.Context, _, _ string) error { return nil }
	agent2.binaryUpdater.prepareFn = func(_ context.Context, p string) error { return os.Chmod(p, 0o755) }
	res3, err := agent2.PollOnce(context.Background())
	if err != nil || res3.Action != SyncActionRestarted {
		t.Fatalf("expected v3 binary update restart, got %+v err=%v", res3, err)
	}

	// Simulate broken v3.0.0 unable to reach CP during DMS window -> rolls back to v2Bytes!
	cpHealthy.Store(false)
	cfgBoot3 := cfg
	cfgBoot3.BinaryVersion = "3.0.0"
	var rbRestarts atomic.Int32
	cfgBoot3.OnRestartRequired = func(_ context.Context, _ string, _ string) error {
		rbRestarts.Add(1)
		return ErrRestartInitiated
	}
	agent3, err := NewSyncAgent(cfgBoot3)
	if err != nil {
		t.Fatalf("NewSyncAgent boot3: %v", err)
	}
	agent3.binaryUpdater.prepareFn = func(_ context.Context, p string) error { return os.Chmod(p, 0o755) }

	dmsRB, err := agent3.CheckPendingBinaryRollbackOnStartup(context.Background())
	if err != nil {
		t.Fatalf("CheckPendingBinaryRollbackOnStartup rollback: %v", err)
	}
	if !dmsRB.Pending || !dmsRB.RolledBack || rbRestarts.Load() != 1 {
		t.Fatalf("expected DMS rollback + restart, got %+v restarts=%d", dmsRB, rbRestarts.Load())
	}
	gotExe, _ := os.ReadFile(exePath)
	if string(gotExe) != string(v2Bytes) {
		t.Fatalf("expected v2 binary restored after DMS rollback, got %q", string(gotExe))
	}

	// Bring CP back online; rebooted v2.0.0 reports rolled_back in ACK and skips failed v3SHA.
	cpHealthy.Store(true)
	agentRebootV2, err := NewSyncAgent(cfgBoot2)
	if err != nil {
		t.Fatalf("NewSyncAgent reboot v2: %v", err)
	}
	if _, err := agentRebootV2.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce after rollback: %v", err)
	}
	fn2 := fetchFleetNode(t, srv, nodeID)
	if fn2.BinaryUpdateStatus != BinaryStatusRolledBack || !strings.Contains(fn2.BinaryRollbackReason, "dead man's switch rollback") {
		t.Fatalf("expected rolled_back telemetry on server, got %+v", fn2)
	}
}

func srvSigningKeyForTest(t *testing.T, srv *Server) ed25519.PrivateKey {
	t.Helper()
	if len(srv.signingKey) != ed25519.PrivateKeySize {
		t.Fatal("server signing key unavailable")
	}
	return srv.signingKey
}

func TestSyncAgent_BinaryDMSBreaksEarlyOnNodeRevoked(t *testing.T) {
	pub, _, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/cp/sync/bundle"):
			w.WriteHeader(http.StatusForbidden)
		case strings.HasPrefix(r.URL.Path, "/api/cp/sync/ack"):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	exePath := filepath.Join(workDir, "dabula")
	prevPath := exePath + ".prev"
	if err := os.WriteFile(exePath, []byte("bad-v2"), 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	if err := os.WriteFile(prevPath, []byte("good-v1"), 0o755); err != nil {
		t.Fatalf("write prev: %v", err)
	}

	updater, err := NewBinaryUpdater(BinaryUpdaterConfig{
		StateDir:        stateDir,
		BinaryPath:      exePath,
		CurrentVersion:  "2.0.0",
		BaseURL:         ts.URL,
		NodeID:          "node-1",
		RollbackTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewBinaryUpdater: %v", err)
	}
	if err := updater.savePendingRollback(&PendingBinaryRollback{
		PreviousPath: prevPath,
		TargetPath:   exePath,
		FromVersion:  "1.0.0",
		ToVersion:    "2.0.0",
		TargetSHA256: strings.Repeat("a", 64),
		BundleRev:    10,
		StartedAt:    time.Now().UTC(),
		Deadline:     time.Now().UTC().Add(30 * time.Second),
	}); err != nil {
		t.Fatalf("savePendingRollback: %v", err)
	}

	agent, err := NewSyncAgent(SyncAgentConfig{
		ControlPlaneURL:    ts.URL,
		NetworkID:          "example-mesh",
		NodeID:             "node-1",
		ControlPlanePubKey: pub,
		ConfigPath:            filepath.Join(workDir, "config.yml"),
		StateDir:              stateDir,
		BinaryPath:            exePath,
		BinaryVersion:         "2.0.0",
		AutoUpdateBinary:      true,
		RollbackTimeout:       30 * time.Second,
		ProbeInterval:         5 * time.Second,
		OnRestartRequired:     func(context.Context, string, string) error { return ErrRestartInitiated },
	})
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}

	start := time.Now()
	res, err := agent.CheckPendingBinaryRollbackOnStartup(context.Background())
	if err != nil {
		t.Fatalf("CheckPendingBinaryRollbackOnStartup: %v", err)
	}
	if !res.Pending || !res.RolledBack {
		t.Fatalf("expected rollback on 403, got %+v", res)
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Second {
		t.Fatalf("403 ErrNodeRevoked took %s (did not break DMS wait early)", elapsed)
	}
}
