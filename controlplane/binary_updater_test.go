package controlplane

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestBinaryUpdaterHappyPathAndDMSVerify(t *testing.T) {
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	exePath := filepath.Join(workDir, "dabula")
	oldBytes := []byte("old-binary-v1.0.0")
	newBytes := []byte("new-binary-v1.1.0-payload")
	newSHA := sha256HexBytes(newBytes)

	if err := os.WriteFile(exePath, oldBytes, 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/cp/sync/bin/linux/amd64" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("node_id") != "node-1" {
			http.Error(w, "missing node_id", http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Dabula-SHA256", newSHA)
		_, _ = w.Write(newBytes)
	}))
	defer ts.Close()

	resolvedExe, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}

	var preflightCalls atomic.Int32
	var restartCalls atomic.Int32
	updater, err := NewBinaryUpdater(BinaryUpdaterConfig{
		StateDir:       stateDir,
		BinaryPath:     exePath,
		CurrentVersion: "1.0.0",
		ConfigPath:     "/etc/dabula/config.yml",
		BaseURL:        ts.URL,
		NodeID:         "node-1",
		Preflight: func(_ context.Context, cand, cfgPath string) error {
			preflightCalls.Add(1)
			if cfgPath != "/etc/dabula/config.yml" {
				t.Fatalf("unexpected configPath %q", cfgPath)
			}
			got, err := os.ReadFile(cand)
			if err != nil {
				return err
			}
			if string(got) != string(newBytes) {
				t.Fatalf("staged binary mismatch")
			}
			return nil
		},
		PrepareBinary: func(_ context.Context, path string) error {
			return os.Chmod(path, 0o755)
		},
	})
	if err != nil {
		t.Fatalf("NewBinaryUpdater: %v", err)
	}

	restarted, err := updater.ApplyTarget(context.Background(), 5, &BinaryTarget{
		Version: "1.1.0",
		SHA256:  newSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, func(_ context.Context, binPath, reason string) error {
		restartCalls.Add(1)
		if binPath != resolvedExe {
			t.Fatalf("unexpected restart path %q (want %q)", binPath, resolvedExe)
		}
		if !strings.Contains(reason, "1.1.0") {
			t.Fatalf("unexpected restart reason %q", reason)
		}
		return ErrRestartInitiated
	})
	if err != nil {
		t.Fatalf("ApplyTarget: %v", err)
	}
	if !restarted {
		t.Fatal("expected restarted=true")
	}
	if preflightCalls.Load() != 1 || restartCalls.Load() != 1 {
		t.Fatalf("unexpected call counts preflight=%d restart=%d", preflightCalls.Load(), restartCalls.Load())
	}

	gotExe, err := os.ReadFile(exePath)
	if err != nil || string(gotExe) != string(newBytes) {
		t.Fatalf("expected swapped binary on disk, got %q (err=%v)", string(gotExe), err)
	}
	gotPrev, err := os.ReadFile(exePath + ".prev")
	if err != nil || string(gotPrev) != string(oldBytes) {
		t.Fatalf("expected previous binary backup, got %q (err=%v)", string(gotPrev), err)
	}
	if !updater.HasPendingRollback() {
		t.Fatal("expected pending_binary_rollback.json to exist")
	}
	status, _ := updater.Status()
	if status != BinaryStatusRestarting {
		t.Fatalf("expected status=%q, got %q", BinaryStatusRestarting, status)
	}

	if err := updater.MarkVerified(); err != nil {
		t.Fatalf("MarkVerified: %v", err)
	}
	if updater.HasPendingRollback() {
		t.Fatal("expected pending rollback cleared after MarkVerified")
	}
	if _, err := os.Stat(filepath.Join(stateDir, PendingBinaryRollbackFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pending file removed, got err=%v", err)
	}
	status, reason := updater.Status()
	if status != BinaryStatusVerified || reason != "" {
		t.Fatalf("expected verified status with empty reason, got %q %q", status, reason)
	}
}

func TestBinaryUpdaterSecurityAndSafetyChecks(t *testing.T) {
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	exePath := filepath.Join(workDir, "dabula")
	origBytes := []byte("original-good-binary")
	if err := os.WriteFile(exePath, origBytes, 0o755); err != nil {
		t.Fatalf("write original binary: %v", err)
	}

	badPayload := []byte("corrupted-payload")
	goodPayload := []byte("valid-payload-bytes")
	goodSHA := sha256HexBytes(goodPayload)

	var serveCorrupt atomic.Bool
	var serveHeaderMismatch atomic.Bool
	serveCorrupt.Store(true)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveHeaderMismatch.Load() {
			w.Header().Set("X-Dabula-SHA256", strings.Repeat("0", 64))
		}
		if serveCorrupt.Load() {
			_, _ = w.Write(badPayload)
			return
		}
		_, _ = w.Write(goodPayload)
	}))
	defer ts.Close()

	var preflightErr atomic.Pointer[error]
	updater, err := NewBinaryUpdater(BinaryUpdaterConfig{
		StateDir:       stateDir,
		BinaryPath:     exePath,
		CurrentVersion: "1.15.0",
		BaseURL:        ts.URL,
		NodeID:         "node-1",
		Preflight: func(_ context.Context, _, _ string) error {
			if p := preflightErr.Load(); p != nil {
				return *p
			}
			return nil
		},
		PrepareBinary: func(_ context.Context, path string) error {
			return os.Chmod(path, 0o755)
		},
	})
	if err != nil {
		t.Fatalf("NewBinaryUpdater: %v", err)
	}

	// 1. Equal version -> skipped, status="idle".
	restarted, err := updater.ApplyTarget(context.Background(), 1, &BinaryTarget{
		Version: "1.15.0",
		SHA256:  goodSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil)
	if err != nil || restarted {
		t.Fatalf("expected equal version skip, got restarted=%v err=%v", restarted, err)
	}
	if st, _ := updater.Status(); st != BinaryStatusIdle {
		t.Fatalf("expected idle status, got %q", st)
	}

	// 2. Downgrade blocked unless AllowDowngrade=true.
	if _, err := updater.ApplyTarget(context.Background(), 2, &BinaryTarget{
		Version: "1.14.0",
		SHA256:  goodSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected downgrade rejection, got %v", err)
	}

	// 3. Invalid SHA-256 & dangerous URLs rejected before download.
	for _, badURL := range []string{
		"https://evil.example/bin",
		"//evil.example/bin",
		"/api/cp/sync/bin/../etc/passwd",
		"/api/cp/sync/bin/linux/amd64?extra=1",
		"/api/cp/sync/bin/linux%2famd64",
		"/bootstrap/bin/linux/amd64",
	} {
		if _, err := updater.ApplyTarget(context.Background(), 3, &BinaryTarget{
			Version: "1.16.0",
			SHA256:  goodSHA,
			URL:     badURL,
		}, nil); err == nil {
			t.Fatalf("expected bad URL %q to be rejected", badURL)
		}
	}
	if _, err := updater.ApplyTarget(context.Background(), 3, &BinaryTarget{
		Version: "1.16.0",
		SHA256:  "not-hex",
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil); err == nil {
		t.Fatal("expected invalid SHA256 rejection")
	}

	// 4. SHA-256 body mismatch aborts & removes .new without touching <exe>.
	if _, err := updater.ApplyTarget(context.Background(), 3, &BinaryTarget{
		Version: "1.16.0",
		SHA256:  goodSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got %v", err)
	}
	if _, err := os.Stat(exePath + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .new removed after sha mismatch, err=%v", err)
	}

	// 5. X-Dabula-SHA256 header mismatch aborts immediately.
	serveCorrupt.Store(false)
	serveHeaderMismatch.Store(true)
	if _, err := updater.ApplyTarget(context.Background(), 3, &BinaryTarget{
		Version: "1.16.0",
		SHA256:  goodSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil); err == nil || !strings.Contains(err.Error(), "X-Dabula-SHA256") {
		t.Fatalf("expected header sha mismatch error, got %v", err)
	}
	serveHeaderMismatch.Store(false)

	// 6. Pre-flight failure aborts & removes .new without touching <exe>.
	pfErr := errors.New("exit status 1: invalid config")
	preflightErr.Store(&pfErr)
	if _, err := updater.ApplyTarget(context.Background(), 4, &BinaryTarget{
		Version: "1.16.0",
		SHA256:  goodSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil); err == nil || !strings.Contains(err.Error(), "pre-flight") {
		t.Fatalf("expected preflight failure, got %v", err)
	}
	if _, err := os.Stat(exePath + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .new removed after preflight failure, err=%v", err)
	}
	gotExe, _ := os.ReadFile(exePath)
	if string(gotExe) != string(origBytes) {
		t.Fatalf("original binary must remain untouched, got %q", string(gotExe))
	}

	// 7. AllowDowngrade=true succeeds when preflight passes.
	preflightErr.Store(nil)
	restarted, err = updater.ApplyTarget(context.Background(), 5, &BinaryTarget{
		Version:        "1.14.0",
		SHA256:         goodSHA,
		URL:            "/api/cp/sync/bin/linux/amd64",
		AllowDowngrade: true,
	}, nil)
	if err != nil || !restarted {
		t.Fatalf("expected AllowDowngrade=true swap to succeed, got restarted=%v err=%v", restarted, err)
	}
}

func TestBinaryUpdaterRollbackAndSkipLoop(t *testing.T) {
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	exePath := filepath.Join(workDir, "dabula")
	oldBytes := []byte("known-good-v1")
	badNewBytes := []byte("broken-v2-cannot-connect")
	badNewSHA := sha256HexBytes(badNewBytes)
	fixedV3Bytes := []byte("fixed-v3")
	fixedV3SHA := sha256HexBytes(fixedV3Bytes)

	if err := os.WriteFile(exePath, oldBytes, 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	var serveV3 atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveV3.Load() {
			_, _ = w.Write(fixedV3Bytes)
			return
		}
		_, _ = w.Write(badNewBytes)
	}))
	defer ts.Close()

	updater, err := NewBinaryUpdater(BinaryUpdaterConfig{
		StateDir:       stateDir,
		BinaryPath:     exePath,
		CurrentVersion: "1.0.0",
		BaseURL:        ts.URL,
		NodeID:         "node-1",
		Preflight:      func(_ context.Context, _, _ string) error { return nil },
		PrepareBinary:  func(_ context.Context, path string) error { return os.Chmod(path, 0o755) },
	})
	if err != nil {
		t.Fatalf("NewBinaryUpdater: %v", err)
	}

	restarted, err := updater.ApplyTarget(context.Background(), 10, &BinaryTarget{
		Version: "2.0.0",
		SHA256:  badNewSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil)
	if err != nil || !restarted {
		t.Fatalf("ApplyTarget: restarted=%v err=%v", restarted, err)
	}

	resolvedExe, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	var rollbackRestarted atomic.Bool
	if err := updater.RollbackPending(context.Background(), "cp unreachable after 45s", func(_ context.Context, path, reason string) error {
		rollbackRestarted.Store(true)
		if path != resolvedExe || !strings.Contains(reason, "45s") {
			t.Fatalf("unexpected rollback callback args path=%q reason=%q", path, reason)
		}
		return ErrRestartInitiated
	}); err != nil {
		t.Fatalf("RollbackPending: %v", err)
	}
	if !rollbackRestarted.Load() {
		t.Fatal("expected rollback restart callback")
	}

	gotExe, _ := os.ReadFile(exePath)
	if string(gotExe) != string(oldBytes) {
		t.Fatalf("expected known-good binary restored, got %q", string(gotExe))
	}
	if updater.HasPendingRollback() {
		t.Fatal("expected pending_binary_rollback.json cleared after rollback")
	}
	st, rsn := updater.Status()
	if st != BinaryStatusRolledBack || !strings.Contains(rsn, "45s") {
		t.Fatalf("unexpected status=%q reason=%q", st, rsn)
	}

	// Reload updater as after process respawn: same SHA must be skipped even across unrelated bundle.Rev bumps!
	updater2, err := NewBinaryUpdater(BinaryUpdaterConfig{
		StateDir:       stateDir,
		BinaryPath:     exePath,
		CurrentVersion: "1.0.0",
		BaseURL:        ts.URL,
		NodeID:         "node-1",
		Preflight:      func(_ context.Context, _, _ string) error { return nil },
		PrepareBinary:  func(_ context.Context, path string) error { return os.Chmod(path, 0o755) },
	})
	if err != nil {
		t.Fatalf("reload BinaryUpdater: %v", err)
	}
	restarted, err = updater2.ApplyTarget(context.Background(), 10, &BinaryTarget{
		Version: "2.0.0",
		SHA256:  badNewSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil)
	if err != nil || restarted {
		t.Fatalf("expected failed SHA at same rev to be skipped, got restarted=%v err=%v", restarted, err)
	}
	restarted, err = updater2.ApplyTarget(context.Background(), 11, &BinaryTarget{
		Version: "2.0.0",
		SHA256:  badNewSHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil)
	if err != nil || restarted {
		t.Fatalf("expected failed SHA across unrelated rev bump to stay skipped, got restarted=%v err=%v", restarted, err)
	}

	// Newer bundle.Rev or different SHA-256 is allowed to retry.
	serveV3.Store(true)
	restarted, err = updater2.ApplyTarget(context.Background(), 11, &BinaryTarget{
		Version: "3.0.0",
		SHA256:  fixedV3SHA,
		URL:     "/api/cp/sync/bin/linux/amd64",
	}, nil)
	if err != nil || !restarted {
		t.Fatalf("expected newer SHA/rev to proceed, got restarted=%v err=%v", restarted, err)
	}
}

func TestDefaultBinaryPreflightExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script preflight test requires unix")
	}
	dir := t.TempDir()
	goodBin := filepath.Join(dir, "good-bin")
	script := "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then echo v1.0.0; exit 0; fi\nif [ \"$1\" = \"-test\" ] && [ \"$2\" = \"-config\" ] && [ -n \"$3\" ]; then exit 0; fi\nexit 1\n"
	if err := os.WriteFile(goodBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	if err := prepareNewBinary(context.Background(), goodBin); err != nil {
		t.Fatalf("prepareNewBinary: %v", err)
	}
	if err := defaultBinaryPreflight(context.Background(), goodBin, "/tmp/cfg.yml"); err != nil {
		t.Fatalf("defaultBinaryPreflight(good): %v", err)
	}

	badBin := filepath.Join(dir, "bad-bin")
	if err := os.WriteFile(badBin, []byte("#!/bin/sh\necho bad config >&2\nexit 2\n"), 0o755); err != nil {
		t.Fatalf("write bad script: %v", err)
	}
	if err := prepareNewBinary(context.Background(), badBin); err != nil {
		t.Fatalf("prepareNewBinary(bad): %v", err)
	}
	if err := defaultBinaryPreflight(context.Background(), badBin, "/tmp/cfg.yml"); err == nil {
		t.Fatal("expected defaultBinaryPreflight to fail on non-zero exit")
	}
}

func TestBinaryUpdaterSymlinkSafeStagingAndHardlinkSwap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink/hardlink swap test requires unix")
	}
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	exePath := filepath.Join(workDir, "dabula")
	victimPath := filepath.Join(workDir, "victim.txt")
	oldBytes := []byte("known-good-v1-payload")
	newBytes := []byte("new-v2-payload")
	newSHA := sha256HexBytes(newBytes)

	if err := os.WriteFile(exePath, oldBytes, 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	if err := os.WriteFile(victimPath, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	// Pre-plant a malicious symlink at <exe>.new pointing to victimPath.
	if err := os.Symlink(victimPath, exePath+".new"); err != nil {
		t.Fatalf("symlink .new: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBytes)
	}))
	defer ts.Close()

	updater, err := NewBinaryUpdater(BinaryUpdaterConfig{
		StateDir:       stateDir,
		BinaryPath:     exePath,
		CurrentVersion: "1.0.0",
		BaseURL:        ts.URL,
		NodeID:         "node-1",
	})
	if err != nil {
		t.Fatalf("NewBinaryUpdater: %v", err)
	}

	dstPath := filepath.Join(workDir, "staged-bin")
	if err := os.Symlink(victimPath, dstPath); err != nil {
		t.Fatalf("symlink dstPath: %v", err)
	}
	if err := updater.downloaderFn(context.Background(), "/api/cp/sync/bin/linux/amd64", dstPath, newSHA, 1<<20); err != nil {
		t.Fatalf("downloaderFn: %v", err)
	}
	gotVictim, _ := os.ReadFile(victimPath)
	if string(gotVictim) != "untouched" {
		t.Fatalf("symlink target was overwritten: got %q", string(gotVictim))
	}
	info, err := os.Lstat(dstPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected regular file replacing symlink, err=%v mode=%v", err, info.Mode())
	}

	origInfo, err := os.Stat(exePath)
	if err != nil {
		t.Fatalf("stat orig exe: %v", err)
	}
	prevPath := exePath + ".prev"
	if err := swapBinaryFiles(exePath, dstPath, prevPath); err != nil {
		t.Fatalf("swapBinaryFiles: %v", err)
	}
	prevInfo, err := os.Stat(prevPath)
	if err != nil {
		t.Fatalf("stat prev exe: %v", err)
	}
	if !os.SameFile(origInfo, prevInfo) {
		t.Fatal("expected swapBinaryFiles to hardlink exePath -> prevPath without ENOENT window")
	}

	// Verify restoreBinaryFile works on non-Mach-O payload (does not run codesign on Darwin).
	if err := restoreBinaryFile(context.Background(), exePath, prevPath); err != nil {
		t.Fatalf("restoreBinaryFile: %v", err)
	}
	restored, _ := os.ReadFile(exePath)
	if string(restored) != string(oldBytes) {
		t.Fatalf("expected restored bytes %q, got %q", string(oldBytes), string(restored))
	}
}
