package controlplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PendingBinaryRollbackFileName = "pending_binary_rollback.json"
	BinaryUpdateStateFileName     = "binary_update_state.json"

	BinaryStatusIdle        = "idle"
	BinaryStatusDownloading = "downloading"
	BinaryStatusVerifying   = "verifying"
	BinaryStatusRestarting  = "restarting"
	BinaryStatusVerified    = "verified"
	BinaryStatusRolledBack  = "rolled_back"
	BinaryStatusFailed      = "failed"

	binarySyncPathPrefix          = "/api/cp/sync/bin/"
	maxBinaryDownloadBytes  int64 = 128 << 20 // 128 MiB
	binaryDownloadTimeout         = 5 * time.Minute
	binaryPreflightVerTime        = 10 * time.Second
	binaryPreflightCfgTime        = 15 * time.Second
	maxPreflightOutputBytes       = 4 << 10
)

// PendingBinaryRollback is written atomically (0600) to pending_binary_rollback.json
// BEFORE swapping the running executable so a failed upgrade recovers cleanly after
// the Dead Man's Switch deadline expires.
type PendingBinaryRollback struct {
	PreviousPath string    `json:"previous_path"`
	TargetPath   string    `json:"target_path"`
	FromVersion  string    `json:"from_version"`
	ToVersion    string    `json:"to_version"`
	TargetSHA256 string    `json:"target_sha256"`
	BundleRev    uint64    `json:"bundle_rev"`
	StartedAt    time.Time `json:"started_at"`
	Deadline     time.Time `json:"deadline"`
}

// BinaryUpdateState persists binary update status, rollback reasons, and failed
// target SHA-256 across restarts to avoid infinite crash-update loops.
type BinaryUpdateState struct {
	Status         string    `json:"status,omitempty"`
	RollbackReason string    `json:"rollback_reason,omitempty"`
	FailedSHA256   string    `json:"failed_sha256,omitempty"`
	FailedRev      uint64    `json:"failed_rev,omitempty"`
	UpdatedAt      time.Time `json:"updated_at,omitzero"`
}

// BinaryPreflightFunc validates a staged candidate binary before atomic swap.
type BinaryPreflightFunc func(ctx context.Context, candidatePath, configPath string) error

// BinaryDownloadFunc streams a verified binary from relPath into dstPath.
type BinaryDownloadFunc func(ctx context.Context, relPath, dstPath, expectedSHA256 string, maxBytes int64) error

// BinaryUpdaterConfig configures Channel 1 self-update and Dead Man's Switch rollback.
type BinaryUpdaterConfig struct {
	StateDir        string
	BinaryPath      string
	CurrentVersion  string
	ConfigPath      string
	BaseURL         string
	NodeID          string
	HTTPClient      *http.Client
	RollbackTimeout time.Duration
	MaxBinaryBytes  int64
	Now             func() time.Time
	Preflight       BinaryPreflightFunc
	PrepareBinary   func(ctx context.Context, path string) error
	Downloader      BinaryDownloadFunc
}

// BinaryUpdater manages authenticated binary downloads, pre-flight checks, atomic
// executable swaps, and Dead Man's Switch rollback.
type BinaryUpdater struct {
	cfg            BinaryUpdaterConfig
	nowFn          func() time.Time
	preflightFn    BinaryPreflightFunc
	prepareFn      func(ctx context.Context, path string) error
	downloaderFn   BinaryDownloadFunc
	maxBinaryBytes int64

	mu      sync.Mutex
	state   BinaryUpdateState
	pending *PendingBinaryRollback
}

// NewBinaryUpdater constructs a BinaryUpdater and loads any persisted update/rollback state.
func NewBinaryUpdater(cfg BinaryUpdaterConfig) (*BinaryUpdater, error) {
	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return nil, errors.New("BinaryUpdater StateDir is required")
	}
	cfg.BinaryPath = strings.TrimSpace(cfg.BinaryPath)
	if cfg.BinaryPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve current executable: %w", err)
		}
		cfg.BinaryPath = exe
	}
	cfg.CurrentVersion = strings.TrimSpace(cfg.CurrentVersion)
	cfg.ConfigPath = strings.TrimSpace(cfg.ConfigPath)
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.NodeID = strings.TrimSpace(cfg.NodeID)
	if cfg.RollbackTimeout <= 0 {
		cfg.RollbackTimeout = DefaultRollbackTimeout
	}
	maxBytes := cfg.MaxBinaryBytes
	if maxBytes <= 0 {
		maxBytes = maxBinaryDownloadBytes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	preflightFn := cfg.Preflight
	if preflightFn == nil {
		preflightFn = defaultBinaryPreflight
	}
	prepareFn := cfg.PrepareBinary
	if prepareFn == nil {
		prepareFn = prepareNewBinary
	}

	u := &BinaryUpdater{
		cfg:            cfg,
		nowFn:          nowFn,
		preflightFn:    preflightFn,
		prepareFn:      prepareFn,
		maxBinaryBytes: maxBytes,
		state:          BinaryUpdateState{Status: BinaryStatusIdle},
	}

	if cfg.Downloader != nil {
		u.downloaderFn = cfg.Downloader
	} else {
		client := cfg.HTTPClient
		if client == nil {
			client = buildStreamHTTPClient(nil)
		}
		u.downloaderFn = func(ctx context.Context, relPath, dstPath, expectedSHA256 string, maxB int64) error {
			if u.cfg.BaseURL == "" {
				return errors.New("binary download base URL is not configured")
			}
			fullURL := fmt.Sprintf("%s%s?node_id=%s", u.cfg.BaseURL, relPath, url.QueryEscape(u.cfg.NodeID))
			return downloadBinaryToFile(ctx, client, fullURL, dstPath, expectedSHA256, maxB)
		}
	}

	if st, err := u.loadState(); err == nil {
		if st.Status == "" {
			st.Status = BinaryStatusIdle
		}
		u.state = st
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load binary update state: %w", err)
	}

	if pend, err := u.loadPendingRollback(); err == nil {
		u.pending = pend
		u.state.Status = BinaryStatusRestarting
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load pending binary rollback: %w", err)
	}

	return u, nil
}

// Status returns the current binary update status and rollback/failure reason.
func (u *BinaryUpdater) Status() (string, string) {
	if u == nil {
		return "", ""
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.state.Status, u.state.RollbackReason
}

// HasPendingRollback reports whether a binary swap is awaiting Dead Man's Switch verification.
func (u *BinaryUpdater) HasPendingRollback() bool {
	if u == nil {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.pending != nil
}

// PendingRollback returns a copy of the pending binary rollback metadata, or nil.
func (u *BinaryUpdater) PendingRollback() *PendingBinaryRollback {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pending == nil {
		return nil
	}
	cp := *u.pending
	return &cp
}

// ApplyTarget evaluates target against the running binary version and, when warranted,
// downloads, verifies, pre-flights, atomically swaps, and requests a restart.
func (u *BinaryUpdater) ApplyTarget(
	ctx context.Context,
	bundleRev uint64,
	target *BinaryTarget,
	onRestartRequired func(ctx context.Context, binaryPath, reason string) error,
) (restarted bool, err error) {
	if u == nil || target == nil {
		return false, nil
	}

	targetVer := strings.TrimSpace(target.Version)
	if targetVer == "" {
		return false, u.recordFailure("binary target version is empty", "", 0)
	}

	expectedSHA, err := validateSHA256Hex(target.SHA256)
	if err != nil {
		return false, u.recordFailure(fmt.Sprintf("invalid binary target sha256: %v", err), "", 0)
	}

	u.mu.Lock()
	failedSHA := u.state.FailedSHA256
	u.mu.Unlock()

	if failedSHA != "" && failedSHA == expectedSHA {
		return false, nil
	}

	cmp, comparable := compareBinaryVersions(u.cfg.CurrentVersion, targetVer)
	if comparable && cmp == 0 {
		u.setStatus(BinaryStatusIdle, "")
		return false, nil
	}
	if comparable && cmp > 0 && !target.AllowDowngrade {
		msg := fmt.Sprintf("binary downgrade rejected: current=%s target=%s", u.cfg.CurrentVersion, targetVer)
		return false, u.recordFailure(msg, "", 0)
	}

	relPath, err := validateBinaryTargetURL(target.URL)
	if err != nil {
		return false, u.recordFailure(fmt.Sprintf("invalid binary target url: %v", err), "", 0)
	}

	exePath, err := resolveBinaryExecutablePath(u.cfg.BinaryPath)
	if err != nil {
		return false, u.recordFailure(fmt.Sprintf("resolve target executable %q: %v", u.cfg.BinaryPath, err), "", 0)
	}

	newPath := exePath + ".new"
	prevPath := exePath + ".prev"
	cleanupNew := true
	defer func() {
		if cleanupNew {
			_ = os.Remove(newPath)
		}
	}()

	u.setStatus(BinaryStatusDownloading, "")

	if err := u.downloaderFn(ctx, relPath, newPath, expectedSHA, u.maxBinaryBytes); err != nil {
		return false, u.recordFailure(fmt.Sprintf("download binary %s: %v", targetVer, err), "", 0)
	}

	u.setStatus(BinaryStatusVerifying, "")

	if err := u.prepareFn(ctx, newPath); err != nil {
		return false, u.recordFailure(fmt.Sprintf("prepare binary %s: %v", targetVer, err), "", 0)
	}
	if err := u.preflightFn(ctx, newPath, u.cfg.ConfigPath); err != nil {
		return false, u.recordFailure(fmt.Sprintf("pre-flight binary %s: %v", targetVer, err), "", 0)
	}

	startedAt := u.nowFn().UTC()
	pending := &PendingBinaryRollback{
		PreviousPath: prevPath,
		TargetPath:   exePath,
		FromVersion:  u.cfg.CurrentVersion,
		ToVersion:    targetVer,
		TargetSHA256: expectedSHA,
		BundleRev:    bundleRev,
		StartedAt:    startedAt,
		Deadline:     startedAt.Add(u.cfg.RollbackTimeout),
	}
	if err := u.savePendingRollback(pending); err != nil {
		return false, u.recordFailure(fmt.Sprintf("persist pending binary rollback: %v", err), "", 0)
	}

	if err := swapBinaryFiles(exePath, newPath, prevPath); err != nil {
		_ = u.removePendingRollback()
		return false, u.recordFailure(fmt.Sprintf("atomic binary swap: %v", err), "", 0)
	}
	cleanupNew = false

	u.mu.Lock()
	u.pending = pending
	u.state.Status = BinaryStatusRestarting
	u.state.RollbackReason = ""
	u.state.UpdatedAt = u.nowFn().UTC()
	_ = u.saveStateLocked()
	u.mu.Unlock()

	if onRestartRequired != nil {
		reason := fmt.Sprintf("binary update %s -> %s (rev %d)", u.cfg.CurrentVersion, targetVer, bundleRev)
		if cbErr := onRestartRequired(ctx, exePath, reason); cbErr != nil && !errors.Is(cbErr, ErrRestartInitiated) {
			rbReason := fmt.Sprintf("binary restart trigger failed: %v", cbErr)
			_ = u.RollbackPending(ctx, rbReason, nil)
			return false, fmt.Errorf("%s", rbReason)
		}
	}
	return true, nil
}

// MarkVerified clears pending_binary_rollback.json after healthy Control Plane contact
// and records status = "verified".
func (u *BinaryUpdater) MarkVerified() error {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	if err := u.removePendingRollback(); err != nil {
		return fmt.Errorf("remove pending binary rollback: %w", err)
	}
	u.pending = nil
	u.state.Status = BinaryStatusVerified
	u.state.RollbackReason = ""
	u.state.FailedSHA256 = ""
	u.state.FailedRev = 0
	u.state.UpdatedAt = u.nowFn().UTC()
	if err := u.saveStateLocked(); err != nil {
		return fmt.Errorf("save verified binary state: %w", err)
	}
	return nil
}

// RollbackPending restores PreviousPath -> TargetPath, records the rollback reason and
// failed SHA-256/rev to prevent retry loops, removes pending_binary_rollback.json, and
// invokes onRestartRequired so the process reboots on the known-good binary.
func (u *BinaryUpdater) RollbackPending(
	ctx context.Context,
	reason string,
	onRestartRequired func(ctx context.Context, binaryPath, reason string) error,
) error {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	pending := u.pending
	if pending == nil {
		loaded, err := u.loadPendingRollback()
		if err != nil {
			u.mu.Unlock()
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("load pending binary rollback: %w", err)
		}
		pending = loaded
	}

	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "binary dead man's switch rollback"
	}

	if err := restoreBinaryFile(ctx, pending.TargetPath, pending.PreviousPath); err != nil {
		u.mu.Unlock()
		return fmt.Errorf("restore binary %s from %s: %w", pending.TargetPath, pending.PreviousPath, err)
	}

	u.state = BinaryUpdateState{
		Status:         BinaryStatusRolledBack,
		RollbackReason: reason,
		FailedSHA256:   pending.TargetSHA256,
		FailedRev:      pending.BundleRev,
		UpdatedAt:      u.nowFn().UTC(),
	}
	if err := u.saveStateLocked(); err != nil {
		u.mu.Unlock()
		return fmt.Errorf("save binary rollback state: %w", err)
	}
	if err := u.removePendingRollback(); err != nil {
		u.mu.Unlock()
		return fmt.Errorf("remove pending binary rollback: %w", err)
	}
	u.pending = nil
	targetPath := pending.TargetPath
	u.mu.Unlock()

	if onRestartRequired != nil {
		if cbErr := onRestartRequired(ctx, targetPath, reason); cbErr != nil && !errors.Is(cbErr, ErrRestartInitiated) {
			return cbErr
		}
	}
	return nil
}

func (u *BinaryUpdater) setStatus(status, reason string) {
	u.mu.Lock()
	u.state.Status = status
	u.state.RollbackReason = reason
	u.state.UpdatedAt = u.nowFn().UTC()
	u.mu.Unlock()
}

func (u *BinaryUpdater) recordFailure(reason, failedSHA string, failedRev uint64) error {
	u.mu.Lock()
	u.state.Status = BinaryStatusFailed
	u.state.RollbackReason = reason
	if failedSHA != "" {
		u.state.FailedSHA256 = failedSHA
		u.state.FailedRev = failedRev
	}
	u.state.UpdatedAt = u.nowFn().UTC()
	_ = u.saveStateLocked()
	u.mu.Unlock()
	return errors.New(reason)
}

func (u *BinaryUpdater) statePath() string {
	return filepath.Join(u.cfg.StateDir, BinaryUpdateStateFileName)
}

func (u *BinaryUpdater) pendingPath() string {
	return filepath.Join(u.cfg.StateDir, PendingBinaryRollbackFileName)
}

func (u *BinaryUpdater) loadState() (BinaryUpdateState, error) {
	raw, err := os.ReadFile(u.statePath())
	if err != nil {
		return BinaryUpdateState{}, err
	}
	var st BinaryUpdateState
	if err := json.Unmarshal(raw, &st); err != nil {
		return BinaryUpdateState{}, err
	}
	return st, nil
}

func (u *BinaryUpdater) saveStateLocked() error {
	raw, err := json.MarshalIndent(u.state, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicWriteFile(u.statePath(), raw, 0600)
}

func (u *BinaryUpdater) loadPendingRollback() (*PendingBinaryRollback, error) {
	raw, err := os.ReadFile(u.pendingPath())
	if err != nil {
		return nil, err
	}
	var p PendingBinaryRollback
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (u *BinaryUpdater) savePendingRollback(p *PendingBinaryRollback) error {
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicWriteFile(u.pendingPath(), raw, 0600)
}

func (u *BinaryUpdater) removePendingRollback() error {
	err := os.Remove(u.pendingPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := syncDir(u.cfg.StateDir); err != nil {
		return fmt.Errorf("sync state dir after removing %s: %w", PendingBinaryRollbackFileName, err)
	}
	return nil
}

func defaultBinaryPreflight(ctx context.Context, candidatePath, configPath string) error {
	verCtx, cancelVer := context.WithTimeout(ctx, binaryPreflightVerTime)
	defer cancelVer()

	if err := runPreflightCmd(verCtx, candidatePath, "-version"); err != nil {
		return fmt.Errorf("version check failed: %w", err)
	}

	if strings.TrimSpace(configPath) != "" {
		cfgCtx, cancelCfg := context.WithTimeout(ctx, binaryPreflightCfgTime)
		defer cancelCfg()

		if err := runPreflightCmd(cfgCtx, candidatePath, "-test", "-config", configPath); err != nil {
			return fmt.Errorf("config test check failed: %w", err)
		}
	}
	return nil
}

func runPreflightCmd(ctx context.Context, binPath string, args ...string) error {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		snippet := strings.TrimSpace(out.String())
		if len(snippet) > maxPreflightOutputBytes {
			snippet = snippet[:maxPreflightOutputBytes]
		}
		if snippet != "" {
			return fmt.Errorf("%w: %s", err, snippet)
		}
		return err
	}
	return nil
}

type binaryHTTPError struct {
	StatusCode int
	Message    string
}

func (e *binaryHTTPError) Error() string {
	return e.Message
}

func downloadBinaryToFile(
	ctx context.Context,
	client *http.Client,
	fullURL string,
	dstPath string,
	expectedSHA256 string,
	maxBytes int64,
) error {
	if client == nil {
		return errors.New("HTTP client is nil")
	}
	if maxBytes <= 0 {
		maxBytes = maxBinaryDownloadBytes
	}

	dlCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		dlCtx, cancel = context.WithTimeout(ctx, binaryDownloadTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, fullURL, nil)
	if err != nil {
		return fmt.Errorf("build binary download request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download binary: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSyncErrorSnippetBytes))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxSyncErrorSnippetBytes))
		return &binaryHTTPError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("download binary failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet))),
		}
	}

	if hdrSHA := strings.TrimSpace(resp.Header.Get("X-Dabula-SHA256")); hdrSHA != "" {
		normHdr, hdrErr := validateSHA256Hex(hdrSHA)
		if hdrErr != nil {
			return fmt.Errorf("invalid X-Dabula-SHA256 header: %w", hdrErr)
		}
		if subtle.ConstantTimeCompare([]byte(normHdr), []byte(expectedSHA256)) != 1 {
			return fmt.Errorf("X-Dabula-SHA256 header mismatch: got %s, want %s", normHdr, expectedSHA256)
		}
	}

	f, err := os.CreateTemp(filepath.Dir(dstPath), ".dabula-new-*")
	if err != nil {
		return fmt.Errorf("create staged binary %s: %w", dstPath, err)
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	mw := io.MultiWriter(f, h)
	written, err := io.Copy(mw, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("stream binary body: %w", err)
	}
	if written == 0 {
		return errors.New("downloaded binary is empty")
	}
	if written > maxBytes {
		return fmt.Errorf("downloaded binary exceeds %d bytes", maxBytes)
	}
	if err := f.Chmod(0o755); err != nil {
		return fmt.Errorf("chmod staged binary %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync staged binary %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close staged binary %s: %w", tmpPath, err)
	}

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA256)) != 1 {
		return fmt.Errorf("binary sha256 mismatch: got %s, want %s", actualSHA, expectedSHA256)
	}

	if err := removeIfExists(dstPath); err != nil {
		return fmt.Errorf("clear existing staged binary %s: %w", dstPath, err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("stage binary %s -> %s: %w", tmpPath, dstPath, err)
	}

	cleanup = false
	return nil
}

func validateSHA256Hex(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return "", fmt.Errorf("expected 64 hex chars, got %d", len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("invalid hex character %q", c)
		}
	}
	return s, nil
}

func validateBinaryTargetURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty URL")
	}
	if strings.ContainsAny(raw, "\r\n\x00 \t\\?#%") {
		return "", errors.New("URL contains disallowed characters, query, fragment, or encoding")
	}
	if !strings.HasPrefix(raw, binarySyncPathPrefix) {
		return "", fmt.Errorf("URL must be a relative path starting with %q", binarySyncPathPrefix)
	}
	rel := strings.TrimPrefix(raw, binarySyncPathPrefix)
	if rel == "" {
		return "", errors.New("missing binary target path")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid path segment in %q", raw)
		}
	}
	if path.Clean(raw) != raw {
		return "", fmt.Errorf("non-canonical binary path %q", raw)
	}
	return raw, nil
}

func resolveBinaryExecutablePath(configured string) (string, error) {
	p := strings.TrimSpace(configured)
	if p == "" {
		return "", errors.New("executable path is empty")
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("eval symlinks for %s: %w", p, err)
	}
	abs, err := filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("abs path for %s: %w", resolved, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", abs, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", abs)
	}
	return abs, nil
}

func removeIfExists(path string) error {
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (parsedSemver, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedSemver{}, false
	}
	lower := strings.ToLower(s)
	if lower == "dev" || strings.HasPrefix(lower, "dev-") || strings.Contains(lower, "dirty") {
		return parsedSemver{}, false
	}
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		if pre == "" {
			return parsedSemver{}, false
		}
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return parsedSemver{}, false
	}
	nums := make([]int, 3)
	for i, part := range parts {
		if part == "" {
			return parsedSemver{}, false
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return parsedSemver{}, false
			}
		}
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 {
			return parsedSemver{}, false
		}
		nums[i] = v
	}
	return parsedSemver{
		major: nums[0],
		minor: nums[1],
		patch: nums[2],
		pre:   pre,
	}, true
}

// compareBinaryVersions compares current vs target version.
// Returns (0, true) if equal, (-1, true) if current < target (upgrade),
// (1, true) if current > target (downgrade), or (0, false) if current is empty/dev/non-semver.
func compareBinaryVersions(current, target string) (int, bool) {
	cur := strings.TrimSpace(current)
	tgt := strings.TrimSpace(target)
	if cur == tgt {
		return 0, true
	}
	if cur == "" {
		return 0, false
	}
	cv, okCur := parseSemver(cur)
	tv, okTgt := parseSemver(tgt)
	if !okCur || !okTgt {
		return 0, false
	}
	if cv.major != tv.major {
		if cv.major < tv.major {
			return -1, true
		}
		return 1, true
	}
	if cv.minor != tv.minor {
		if cv.minor < tv.minor {
			return -1, true
		}
		return 1, true
	}
	if cv.patch != tv.patch {
		if cv.patch < tv.patch {
			return -1, true
		}
		return 1, true
	}
	if cv.pre == tv.pre {
		return 0, true
	}
	if cv.pre == "" {
		return 1, true // release > prerelease
	}
	if tv.pre == "" {
		return -1, true // prerelease < release
	}
	return compareSemverPre(cv.pre, tv.pre), true
}

func compareSemverPre(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, aNum := parsePreUint(pa[i])
		nb, bNum := parsePreUint(pb[i])
		switch {
		case aNum && bNum:
			if na < nb {
				return -1
			}
			return 1
		case aNum && !bNum:
			return -1
		case !aNum && bNum:
			return 1
		default:
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func parsePreUint(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
