package controlplane

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxBinaryBytes     int64 = 128 << 20
	maxUpstreamSHA256SumsSize int64 = 1 << 20
	binaryMirrorPrefix              = "/bootstrap/bin/"
)

var allowedMirrorTargets = []struct {
	os   string
	arch string
	ext  string
}{
	{os: "linux", arch: "amd64", ext: ""},
	{os: "linux", arch: "arm64", ext: ""},
	{os: "darwin", arch: "amd64", ext: ""},
	{os: "darwin", arch: "arm64", ext: ""},
	{os: "windows", arch: "amd64", ext: ".exe"},
}

// BinaryMirrorConfig configures the local-first binary mirror and SHA-256 verified cache.
type BinaryMirrorConfig struct {
	ReleasesDir                  string
	UpstreamBaseURL              string
	Version                      string
	HTTPClient                   *http.Client
	MaxBinaryBytes               int64
	AllowInsecureUpstreamForTest bool
}

// BinaryMirror serves release binaries from a local directory and optionally
// fetches, SHA-256 verifies, and caches missing targets from an HTTPS upstream.
type BinaryMirror struct {
	cfg             BinaryMirrorConfig
	upstreamBaseURL string

	mu              sync.Mutex
	version         string
	activeUpstream  string
	targetLocks     map[string]*sync.Mutex
}

// BinaryReleaseTargetInfo describes one supported OS/arch release binary in BinaryMirror.
type BinaryReleaseTargetInfo struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Platform  string `json:"platform"`
	Filename  string `json:"filename"`
	SHA256    string `json:"sha256,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	Cached    bool   `json:"cached"`
}

// BinaryMirrorStatus summarizes the cached release binaries and SHA256SUMS state.
type BinaryMirrorStatus struct {
	Version            string                    `json:"version,omitempty"`
	ReleasesDir        string                    `json:"releases_dir,omitempty"`
	UpstreamConfigured bool                      `json:"upstream_configured"`
	SHA256SUMS         string                    `json:"sha256sums,omitempty"`
	Targets            []BinaryReleaseTargetInfo `json:"targets"`
}

// NewBinaryMirror creates a BinaryMirror with strict target allowlisting and
// HTTPS-only upstream enforcement (unless AllowInsecureUpstreamForTest is set).
func NewBinaryMirror(cfg BinaryMirrorConfig) (*BinaryMirror, error) {
	if cfg.MaxBinaryBytes <= 0 {
		cfg.MaxBinaryBytes = defaultMaxBinaryBytes
	}
	var upstream string
	if raw := strings.TrimSpace(cfg.UpstreamBaseURL); raw != "" {
		validated, err := validateMirrorUpstreamURL(raw, cfg.AllowInsecureUpstreamForTest)
		if err != nil {
			return nil, err
		}
		upstream = validated
	}
	client := cloneMirrorHTTPClient(cfg.HTTPClient, cfg.AllowInsecureUpstreamForTest)
	cfg.HTTPClient = client

	return &BinaryMirror{
		cfg:             cfg,
		upstreamBaseURL: upstream,
		activeUpstream:  upstream,
		version:         strings.TrimSpace(cfg.Version),
		targetLocks:     make(map[string]*sync.Mutex),
	}, nil
}

func validateMirrorUpstreamURL(raw string, allowInsecure bool) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00 \t") {
		return "", errors.New("upstream base URL contains invalid whitespace or control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid upstream base URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if allowInsecure {
		if scheme != "https" && scheme != "http" {
			return "", fmt.Errorf("invalid upstream URL scheme %q", u.Scheme)
		}
	} else if scheme != "https" {
		return "", fmt.Errorf("upstream base URL must use https scheme (got %q)", u.Scheme)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("upstream base URL must be a plain base URL without userinfo, query, or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func cloneMirrorHTTPClient(in *http.Client, allowInsecure bool) *http.Client {
	var out http.Client
	if in != nil {
		out = *in
	}
	if out.Timeout <= 0 {
		out.Timeout = 60 * time.Second
	}
	prevCheck := out.CheckRedirect
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if !allowInsecure && scheme != "https" {
			return fmt.Errorf("refusing non-https redirect to %q", req.URL.Scheme)
		}
		if allowInsecure && scheme != "https" && scheme != "http" {
			return fmt.Errorf("refusing unsupported redirect scheme %q", req.URL.Scheme)
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		return nil
	}
	return &out
}

// ServeHTTP handles GET/HEAD /bootstrap/bin/SHA256SUMS and /bootstrap/bin/{os}/{arch}.
func (m *BinaryMirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.URL.Path, binaryMirrorPrefix) {
		http.NotFound(w, r)
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, binaryMirrorPrefix)
	m.ServeRelativePath(w, r, rel)
}

// ServeRelativePath handles GET/HEAD relative paths ("SHA256SUMS" or "{os}/{arch}").
func (m *BinaryMirror) ServeRelativePath(w http.ResponseWriter, r *http.Request, rel string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if rel == "SHA256SUMS" {
		m.serveSHA256SUMS(w, r)
		return
	}
	if hasUnsafePathSegment(rel) {
		http.Error(w, "invalid target path", http.StatusBadRequest)
		return
	}
	parts := strings.Split(rel, "/")
	if len(parts) != 2 {
		http.Error(w, "expected {os}/{arch}", http.StatusBadRequest)
		return
	}
	osName, archName := parts[0], parts[1]
	ext, ok := lookupAllowedMirrorTarget(osName, archName)
	if !ok {
		http.Error(w, "unsupported target os/arch", http.StatusBadRequest)
		return
	}
	m.serveBinary(w, r, osName, archName, ext)
}

// ServeBinary serves a specific {os}/{arch} binary after allowlist validation.
func (m *BinaryMirror) ServeBinary(w http.ResponseWriter, r *http.Request, osName, archName string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ext, ok := lookupAllowedMirrorTarget(osName, archName)
	if !ok {
		http.Error(w, "unsupported target os/arch", http.StatusBadRequest)
		return
	}
	m.serveBinary(w, r, osName, archName, ext)
}

func (m *BinaryMirror) serveSHA256SUMS(w http.ResponseWriter, r *http.Request) {
	localSums, err := m.readLocalSHA256SUMS()
	if err != nil {
		http.Error(w, "checksum list unavailable", http.StatusInternalServerError)
		return
	}

	resolved := make(map[string]string, len(allowedMirrorTargets))
	hasMissingLocal := false
	for _, t := range allowedMirrorTargets {
		p, found := m.findLocalBinary(t.os, t.arch, t.ext)
		if !found {
			hasMissingLocal = true
			continue
		}
		sum, err := hashFileSHA256(p)
		if err != nil {
			http.Error(w, "checksum list unavailable", http.StatusInternalServerError)
			return
		}
		if expected, hasExpected := lookupTargetHashInMap(localSums, t.os, t.arch, t.ext); hasExpected {
			if subtle.ConstantTimeCompare([]byte(sum), []byte(expected)) != 1 {
				http.Error(w, "checksum list unavailable", http.StatusInternalServerError)
				return
			}
		}
		resolved[canonicalBinaryFilename(t.os, t.arch, t.ext)] = sum
	}

	upstreamURL := m.currentUpstreamBaseURL()
	if hasMissingLocal && upstreamURL != "" {
		sumsBody, err := m.fetchUpstreamBytes(r.Context(), upstreamURL+"/SHA256SUMS", maxUpstreamSHA256SumsSize)
		if err != nil {
			if len(resolved) == 0 {
				http.Error(w, "checksum list unavailable", http.StatusBadGateway)
				return
			}
		} else {
			upstreamSums, err := parseSHA256SUMS(string(sumsBody))
			if err != nil {
				if len(resolved) == 0 {
					http.Error(w, "checksum list unavailable", http.StatusBadGateway)
					return
				}
			} else {
				for _, t := range allowedMirrorTargets {
					name := canonicalBinaryFilename(t.os, t.arch, t.ext)
					if _, ok := resolved[name]; ok {
						continue
					}
					if expected, ok := lookupTargetHashInMap(upstreamSums, t.os, t.arch, t.ext); ok {
						resolved[name] = expected
					}
				}
			}
		}
	}

	var out strings.Builder
	for _, t := range allowedMirrorTargets {
		name := canonicalBinaryFilename(t.os, t.arch, t.ext)
		sum, ok := resolved[name]
		if !ok {
			continue
		}
		out.WriteString(sum)
		out.WriteString("  ")
		out.WriteString(name)
		out.WriteByte('\n')
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, out.String())
	}
}

func (m *BinaryMirror) serveBinary(w http.ResponseWriter, r *http.Request, osName, archName, ext string) {
	localPath, sumHex, err := m.resolveTargetBinary(r.Context(), osName, archName, ext)
	if err != nil {
		if errors.Is(err, errMirrorNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "binary unavailable", http.StatusBadGateway)
		return
	}

	f, err := os.Open(localPath)
	if err != nil {
		http.Error(w, "failed to open cached binary", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		http.Error(w, "failed to stat cached binary", http.StatusInternalServerError)
		return
	}

	downloadName := "dabula" + ext
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Dabula-SHA256", sumHex)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", downloadName))
	http.ServeContent(w, r, downloadName, info.ModTime(), f)
}

var (
	errMirrorNotFound         = errors.New("binary not found in local releases directory")
	errMirrorChecksumMismatch = errors.New("upstream SHA-256 verification failed")
)

func (m *BinaryMirror) resolveTargetBinary(ctx context.Context, osName, archName, ext string) (string, string, error) {
	if localPath, found := m.findLocalBinary(osName, archName, ext); found {
		sum, err := m.verifyLocalBinary(localPath, osName, archName, ext)
		if err != nil {
			return "", "", err
		}
		return localPath, sum, nil
	}
	upstreamURL := m.currentUpstreamBaseURL()
	if upstreamURL == "" {
		return "", "", errMirrorNotFound
	}

	lock := m.lockForTarget(osName, archName)
	lock.Lock()
	defer lock.Unlock()

	if localPath, found := m.findLocalBinary(osName, archName, ext); found {
		sum, err := m.verifyLocalBinary(localPath, osName, archName, ext)
		if err != nil {
			return "", "", err
		}
		return localPath, sum, nil
	}
	return m.fetchVerifyAndCache(ctx, upstreamURL, osName, archName, ext)
}

func (m *BinaryMirror) verifyLocalBinary(localPath, osName, archName, ext string) (string, error) {
	sum, err := hashFileSHA256(localPath)
	if err != nil {
		return "", fmt.Errorf("hash local binary: %w", err)
	}
	localSums, err := m.readLocalSHA256SUMS()
	if err != nil {
		return "", err
	}
	if expected, ok := lookupTargetHashInMap(localSums, osName, archName, ext); ok {
		if subtle.ConstantTimeCompare([]byte(sum), []byte(expected)) != 1 {
			return "", fmt.Errorf("%w: local binary does not match SHA256SUMS", errMirrorChecksumMismatch)
		}
	}
	return sum, nil
}

func (m *BinaryMirror) fetchVerifyAndCache(ctx context.Context, upstreamURL, osName, archName, ext string) (string, string, error) {
	if strings.TrimSpace(m.cfg.ReleasesDir) == "" {
		return "", "", errors.New("releases directory is not configured for caching")
	}

	sumsBody, err := m.fetchUpstreamBytes(ctx, upstreamURL+"/SHA256SUMS", maxUpstreamSHA256SumsSize)
	if err != nil {
		return "", "", fmt.Errorf("fetch upstream SHA256SUMS: %w", err)
	}
	sumsMap, err := parseSHA256SUMS(string(sumsBody))
	if err != nil {
		return "", "", fmt.Errorf("parse upstream SHA256SUMS: %w", err)
	}
	expectedHex, ok := lookupTargetHashInMap(sumsMap, osName, archName, ext)
	if !ok {
		return "", "", fmt.Errorf("%w: missing SHA256SUMS entry for %s/%s", errMirrorChecksumMismatch, osName, archName)
	}

	binURL := upstreamURL + "/" + canonicalBinaryFilename(osName, archName, ext)
	if relName, foundName := lookupTargetFilenameInMap(sumsMap, osName, archName, ext); foundName && !hasUnsafePathSegment(relName) {
		binURL = upstreamURL + "/" + strings.TrimLeft(relName, "./")
	}

	binData, err := m.fetchUpstreamBytes(ctx, binURL, m.cfg.MaxBinaryBytes)
	if err != nil {
		return "", "", fmt.Errorf("fetch upstream binary: %w", err)
	}

	actualSum := sha256.Sum256(binData)
	actualHex := hex.EncodeToString(actualSum[:])
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return "", "", fmt.Errorf("%w: expected %s, got %s", errMirrorChecksumMismatch, expectedHex, actualHex)
	}

	destPath := filepath.Join(m.cfg.ReleasesDir, canonicalBinaryFilename(osName, archName, ext))
	if err := atomicWriteFile(destPath, binData, 0755); err != nil {
		return "", "", fmt.Errorf("cache verified binary: %w", err)
	}
	return destPath, actualHex, nil
}

func (m *BinaryMirror) fetchUpstreamBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d from %s", resp.StatusCode, rawURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("upstream response exceeds max allowed bytes (%d)", maxBytes)
	}
	return data, nil
}

func (m *BinaryMirror) findLocalBinary(osName, archName, ext string) (string, bool) {
	dir := strings.TrimSpace(m.cfg.ReleasesDir)
	if dir == "" {
		return "", false
	}
	candidates := []string{
		filepath.Join(dir, canonicalBinaryFilename(osName, archName, ext)),
		filepath.Join(dir, osName, archName, "dabula"+ext),
		filepath.Join(dir, osName+"-"+archName, "dabula"+ext),
	}
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			return p, true
		}
	}
	return "", false
}

func (m *BinaryMirror) readLocalSHA256SUMS() (map[string]string, error) {
	dir := strings.TrimSpace(m.cfg.ReleasesDir)
	if dir == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return parseSHA256SUMS(string(raw))
}

func (m *BinaryMirror) currentUpstreamBaseURL() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeUpstream != "" {
		return m.activeUpstream
	}
	return m.upstreamBaseURL
}

func (m *BinaryMirror) lockForTarget(osName, archName string) *sync.Mutex {
	key := osName + "/" + archName
	m.mu.Lock()
	defer m.mu.Unlock()
	if lk, ok := m.targetLocks[key]; ok {
		return lk
	}
	lk := &sync.Mutex{}
	m.targetLocks[key] = lk
	return lk
}

func lookupAllowedMirrorTarget(osName, archName string) (string, bool) {
	for _, t := range allowedMirrorTargets {
		if t.os == osName && t.arch == archName {
			return t.ext, true
		}
	}
	return "", false
}

func canonicalBinaryFilename(osName, archName, ext string) string {
	return "dabula-" + osName + "-" + archName + ext
}

func targetCandidateNames(osName, archName, ext string) []string {
	return []string{
		canonicalBinaryFilename(osName, archName, ext),
		path.Join(osName, archName, "dabula"+ext),
		path.Join(osName+"-"+archName, "dabula"+ext),
	}
}

func lookupTargetHashInMap(sums map[string]string, osName, archName, ext string) (string, bool) {
	if len(sums) == 0 {
		return "", false
	}
	for _, name := range targetCandidateNames(osName, archName, ext) {
		if h, ok := sums[name]; ok {
			return h, true
		}
	}
	return "", false
}

func lookupTargetFilenameInMap(sums map[string]string, osName, archName, ext string) (string, bool) {
	if len(sums) == 0 {
		return "", false
	}
	for _, name := range targetCandidateNames(osName, archName, ext) {
		if _, ok := sums[name]; ok {
			return name, true
		}
	}
	return "", false
}

func parseSHA256SUMS(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("malformed SHA256SUMS line %q", line)
		}
		sumHex := strings.ToLower(fields[0])
		if !isValidSHA256Hex(sumHex) {
			return nil, fmt.Errorf("invalid SHA-256 hex %q", fields[0])
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		name = filepath.ToSlash(name)
		if hasUnsafePathSegment(name) {
			return nil, fmt.Errorf("unsafe filename %q in SHA256SUMS", fields[1])
		}
		out[name] = sumHex
	}
	return out, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func hasUnsafePathSegment(s string) bool {
	if s == "" || strings.ContainsRune(s, '\x00') || strings.Contains(s, "\\") {
		return true
	}
	if strings.ContainsAny(s, "\r\n \t") {
		return true
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func hashFileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Status returns the current cached binary inventory and SHA256SUMS manifest.
func (m *BinaryMirror) Status() BinaryMirrorStatus {
	m.mu.Lock()
	ver := m.version
	m.mu.Unlock()

	localSums, _ := m.readLocalSHA256SUMS()
	targets := make([]BinaryReleaseTargetInfo, 0, len(allowedMirrorTargets))
	var sumsOut strings.Builder

	for _, t := range allowedMirrorTargets {
		filename := canonicalBinaryFilename(t.os, t.arch, t.ext)
		info := BinaryReleaseTargetInfo{
			OS:       t.os,
			Arch:     t.arch,
			Platform: t.os + "/" + t.arch,
			Filename: filename,
		}
		if p, found := m.findLocalBinary(t.os, t.arch, t.ext); found {
			if st, statErr := os.Stat(p); statErr == nil && st.Mode().IsRegular() {
				if sum, hashErr := hashFileSHA256(p); hashErr == nil {
					valid := true
					if expected, hasExpected := lookupTargetHashInMap(localSums, t.os, t.arch, t.ext); hasExpected {
						valid = subtle.ConstantTimeCompare([]byte(sum), []byte(expected)) == 1
					}
					if valid {
						info.Cached = true
						info.SHA256 = sum
						info.SizeBytes = st.Size()
						sumsOut.WriteString(sum)
						sumsOut.WriteString("  ")
						sumsOut.WriteString(filename)
						sumsOut.WriteByte('\n')
					}
				}
			}
		}
		targets = append(targets, info)
	}

	return BinaryMirrorStatus{
		Version:            ver,
		ReleasesDir:        m.cfg.ReleasesDir,
		UpstreamConfigured: m.upstreamBaseURL != "",
		SHA256SUMS:         sumsOut.String(),
		Targets:            targets,
	}
}

// LocalSHA256SUMS returns the SHA256SUMS content for locally cached, verified binaries.
func (m *BinaryMirror) LocalSHA256SUMS() string {
	return m.Status().SHA256SUMS
}

// HasLocalBinary reports whether the given os/arch binary exists locally with expectedHex SHA-256.
func (m *BinaryMirror) HasLocalBinary(osName, archName, expectedHex string) bool {
	ext, ok := lookupAllowedMirrorTarget(osName, archName)
	if !ok {
		return false
	}
	p, found := m.findLocalBinary(osName, archName, ext)
	if !found {
		return false
	}
	sum, err := hashFileSHA256(p)
	if err != nil {
		return false
	}
	if expectedHex != "" {
		return subtle.ConstantTimeCompare([]byte(sum), []byte(strings.ToLower(strings.TrimSpace(expectedHex)))) == 1
	}
	return true
}

// ApplyReplicaBinary verifies data against expectedHex and atomically stores it in ReleasesDir.
func (m *BinaryMirror) ApplyReplicaBinary(osName, archName, expectedHex string, data []byte) error {
	if strings.TrimSpace(m.cfg.ReleasesDir) == "" {
		return errors.New("releases directory is not configured")
	}
	ext, ok := lookupAllowedMirrorTarget(osName, archName)
	if !ok {
		return fmt.Errorf("unsupported target %s/%s", osName, archName)
	}
	expectedHex = strings.ToLower(strings.TrimSpace(expectedHex))
	if !isValidSHA256Hex(expectedHex) {
		return fmt.Errorf("invalid expected sha256 %q", expectedHex)
	}
	actual := sha256.Sum256(data)
	actualHex := hex.EncodeToString(actual[:])
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return fmt.Errorf("%w: expected %s, got %s", errMirrorChecksumMismatch, expectedHex, actualHex)
	}
	lock := m.lockForTarget(osName, archName)
	lock.Lock()
	defer lock.Unlock()
	destPath := filepath.Join(m.cfg.ReleasesDir, canonicalBinaryFilename(osName, archName, ext))
	return atomicWriteFile(destPath, data, 0755)
}

// WriteLocalSHA256SUMS validates and atomically writes SHA256SUMS into ReleasesDir.
func (m *BinaryMirror) WriteLocalSHA256SUMS(raw string) error {
	if strings.TrimSpace(m.cfg.ReleasesDir) == "" {
		return errors.New("releases directory is not configured")
	}
	if _, err := parseSHA256SUMS(raw); err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(m.cfg.ReleasesDir, "SHA256SUMS"), []byte(raw), 0644)
}

// SyncRelease fetches, SHA-256 verifies, and caches release binaries from UpstreamBaseURL.
// If version is non-empty, it validates version and tries <UpstreamBaseURL>/<version>/SHA256SUMS
// before falling back to <UpstreamBaseURL>/SHA256SUMS.
func (m *BinaryMirror) SyncRelease(ctx context.Context, version string, targets []string) (BinaryMirrorStatus, error) {
	if strings.TrimSpace(m.cfg.ReleasesDir) == "" {
		return BinaryMirrorStatus{}, errors.New("releases directory is not configured")
	}
	version = strings.TrimSpace(version)
	if version != "" && hasUnsafePathSegment(version) {
		return BinaryMirrorStatus{}, fmt.Errorf("invalid release version %q", version)
	}
	if m.upstreamBaseURL == "" {
		return BinaryMirrorStatus{}, errors.New("upstream base URL is not configured")
	}

	var wantedTargets map[string]struct{}
	if len(targets) > 0 {
		wantedTargets = make(map[string]struct{}, len(targets))
		for _, raw := range targets {
			plat := strings.ToLower(strings.TrimSpace(raw))
			osName, archName, ok := strings.Cut(plat, "/")
			if !ok {
				return BinaryMirrorStatus{}, fmt.Errorf("invalid target platform %q (expected os/arch)", raw)
			}
			if _, allowed := lookupAllowedMirrorTarget(osName, archName); !allowed {
				return BinaryMirrorStatus{}, fmt.Errorf("unsupported target platform %q", raw)
			}
			wantedTargets[osName+"/"+archName] = struct{}{}
		}
	}

	baseURL := m.upstreamBaseURL
	var sumsBody []byte
	var err error
	if version != "" && !strings.HasSuffix(baseURL, "/"+version) {
		versionedBase := baseURL + "/" + version
		sumsBody, err = m.fetchUpstreamBytes(ctx, versionedBase+"/SHA256SUMS", maxUpstreamSHA256SumsSize)
		if err == nil {
			baseURL = versionedBase
		}
	}
	if sumsBody == nil {
		sumsBody, err = m.fetchUpstreamBytes(ctx, baseURL+"/SHA256SUMS", maxUpstreamSHA256SumsSize)
		if err != nil {
			return BinaryMirrorStatus{}, fmt.Errorf("fetch upstream SHA256SUMS: %w", err)
		}
	}

	sumsMap, err := parseSHA256SUMS(string(sumsBody))
	if err != nil {
		return BinaryMirrorStatus{}, fmt.Errorf("parse upstream SHA256SUMS: %w", err)
	}

	var syncedSums strings.Builder
	for _, t := range allowedMirrorTargets {
		plat := t.os + "/" + t.arch
		if wantedTargets != nil {
			if _, ok := wantedTargets[plat]; !ok {
				continue
			}
		}
		expectedHex, ok := lookupTargetHashInMap(sumsMap, t.os, t.arch, t.ext)
		if !ok {
			if wantedTargets != nil {
				return BinaryMirrorStatus{}, fmt.Errorf("%w: missing SHA256SUMS entry for %s", errMirrorChecksumMismatch, plat)
			}
			continue
		}

		lock := m.lockForTarget(t.os, t.arch)
		lock.Lock()
		needsDownload := true
		if p, found := m.findLocalBinary(t.os, t.arch, t.ext); found {
			if curSum, hErr := hashFileSHA256(p); hErr == nil && subtle.ConstantTimeCompare([]byte(curSum), []byte(expectedHex)) == 1 {
				needsDownload = false
			}
		}
		if needsDownload {
			binURL := baseURL + "/" + canonicalBinaryFilename(t.os, t.arch, t.ext)
			if relName, foundName := lookupTargetFilenameInMap(sumsMap, t.os, t.arch, t.ext); foundName && !hasUnsafePathSegment(relName) {
				binURL = baseURL + "/" + strings.TrimLeft(relName, "./")
			}
			binData, fetchErr := m.fetchUpstreamBytes(ctx, binURL, m.cfg.MaxBinaryBytes)
			if fetchErr != nil {
				lock.Unlock()
				return BinaryMirrorStatus{}, fmt.Errorf("fetch upstream binary %s: %w", plat, fetchErr)
			}
			actualSum := sha256.Sum256(binData)
			actualHex := hex.EncodeToString(actualSum[:])
			if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
				lock.Unlock()
				return BinaryMirrorStatus{}, fmt.Errorf("%w: %s expected %s, got %s", errMirrorChecksumMismatch, plat, expectedHex, actualHex)
			}
			destPath := filepath.Join(m.cfg.ReleasesDir, canonicalBinaryFilename(t.os, t.arch, t.ext))
			if writeErr := atomicWriteFile(destPath, binData, 0755); writeErr != nil {
				lock.Unlock()
				return BinaryMirrorStatus{}, fmt.Errorf("cache verified binary %s: %w", plat, writeErr)
			}
		}
		lock.Unlock()

		syncedSums.WriteString(expectedHex)
		syncedSums.WriteString("  ")
		syncedSums.WriteString(canonicalBinaryFilename(t.os, t.arch, t.ext))
		syncedSums.WriteByte('\n')
	}

	if syncedSums.Len() > 0 {
		if err := atomicWriteFile(filepath.Join(m.cfg.ReleasesDir, "SHA256SUMS"), []byte(syncedSums.String()), 0644); err != nil {
			return BinaryMirrorStatus{}, fmt.Errorf("write SHA256SUMS: %w", err)
		}
	}

	m.mu.Lock()
	m.activeUpstream = baseURL
	if version != "" {
		m.version = version
	}
	m.mu.Unlock()
	return m.Status(), nil
}
