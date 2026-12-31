package controlplane

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type RouteSetBlobStore struct {
	mu          sync.Mutex
	rootDir     string
	blobsDir    string
	ownersDir   string
	gracePeriod time.Duration
	inFlight    map[string]int
	closed      bool
	cachedPins  map[string]map[string]string // ownerID -> (assetName -> sha256)
}

type ownerRecord struct {
	OwnerID   string                  `json:"owner_id"`
	Manifest  *SignedRouteSetManifest `json:"manifest"`
	UpdatedAt time.Time               `json:"updated_at"`
	Pins      map[string]string       `json:"pins"`
}

func NewRouteSetBlobStore(rootDir string) (*RouteSetBlobStore, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("abs root dir: %w", err)
	}
	blobsDir := filepath.Join(absRoot, "blobs")
	ownersDir := filepath.Join(absRoot, "owners")

	if err := os.MkdirAll(blobsDir, 0700); err != nil {
		return nil, fmt.Errorf("create blobs dir: %w", err)
	}
	if err := os.MkdirAll(ownersDir, 0700); err != nil {
		return nil, fmt.Errorf("create owners dir: %w", err)
	}

	return &RouteSetBlobStore{
		rootDir:     absRoot,
		blobsDir:    blobsDir,
		ownersDir:   ownersDir,
		gracePeriod: 10 * time.Minute,
		inFlight:    make(map[string]int),
		cachedPins:  make(map[string]map[string]string),
	}, nil
}

func sanitizeOwnerID(ownerID string) (string, error) {
	if ownerID == "" || strings.Contains(ownerID, "..") || strings.Contains(ownerID, "/") || strings.Contains(ownerID, "\\") {
		return "", fmt.Errorf("invalid owner id %q", ownerID)
	}
	// Further validation to ensure safe filename
	for _, r := range ownerID {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return "", fmt.Errorf("invalid characters in owner id %q", ownerID)
		}
	}
	return ownerID, nil
}

func (s *RouteSetBlobStore) SetGracePeriod(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gracePeriod = d
}

func (s *RouteSetBlobStore) PutBlob(sha256Hex string, data []byte) (string, error) {
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	if len(sha256Hex) != 64 {
		return "", errors.New("invalid sha256 hex length")
	}

	hasher := sha256.New()
	if _, err := hasher.Write(data); err != nil {
		return "", fmt.Errorf("hash data: %w", err)
	}
	calcHex := hex.EncodeToString(hasher.Sum(nil))
	if calcHex != sha256Hex {
		return "", errors.New("sha256 mismatch")
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", errors.New("blob store is closed")
	}
	s.mu.Unlock()

	blobPath := filepath.Join(s.blobsDir, sha256Hex)

	// Check if already exists and is valid (size and SHA-256).
	if fi, err := os.Stat(blobPath); err == nil && !fi.IsDir() && fi.Size() == int64(len(data)) {
		if verifyBlobFileSHA256(blobPath, sha256Hex) == nil {
			return blobPath, nil
		}
	}

	// Atomic write
	tmpFile, err := os.CreateTemp(s.blobsDir, ".blob-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temp blob: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("chmod blob: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("write blob: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("sync blob: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close blob: %w", err)
	}

	if err := os.Rename(tmpPath, blobPath); err != nil {
		return "", fmt.Errorf("rename blob: %w", err)
	}
	cleanup = false

	return blobPath, nil
}

func (s *RouteSetBlobStore) PinInFlight(sha256Hex string) func() {
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	s.mu.Lock()
	s.inFlight[sha256Hex]++
	s.mu.Unlock()

	once := sync.Once{}
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.inFlight[sha256Hex]--
			if s.inFlight[sha256Hex] <= 0 {
				delete(s.inFlight, sha256Hex)
			}
		})
	}
}

func (s *RouteSetBlobStore) ownerFilePath(safeOwnerID string) string {
	return filepath.Join(s.ownersDir, safeOwnerID+".json")
}

func verifyBlobFileSHA256(blobPath, expectedSHA256 string) error {
	fi, err := os.Stat(blobPath)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("blob path %s is a directory", blobPath)
	}
	f, err := os.Open(blobPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return err
	}
	if hex.EncodeToString(hasher.Sum(nil)) != expectedSHA256 {
		return fmt.Errorf("blob hash mismatch on disk for %s", expectedSHA256)
	}
	return nil
}

func (s *RouteSetBlobStore) readOwnerRecordLocked(safeOwner string) (*ownerRecord, error) {
	ownerPath := s.ownerFilePath(safeOwner)
	data, err := os.ReadFile(ownerPath)
	if err != nil {
		return nil, err
	}
	var rec ownerRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *RouteSetBlobStore) CommitOwnerManifest(ownerID string, manifest *SignedRouteSetManifest, pins map[string]string) error {
	safeOwner, err := sanitizeOwnerID(ownerID)
	if err != nil {
		return err
	}
	if manifest == nil {
		return errors.New("manifest cannot be nil")
	}

	normalizedPins := make(map[string]string, len(pins))
	for assetName, shaHex := range pins {
		if !IsValidRouteSetAssetName(assetName) {
			return fmt.Errorf("invalid asset name %q", assetName)
		}
		shaHex = strings.ToLower(strings.TrimSpace(shaHex))
		if len(shaHex) != 64 {
			return fmt.Errorf("invalid sha256 for asset %q", assetName)
		}
		normalizedPins[assetName] = shaHex
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("blob store is closed")
	}

	// Verify all pinned blobs exist on disk
	for assetName, shaHex := range normalizedPins {
		blobPath := filepath.Join(s.blobsDir, shaHex)
		if fi, err := os.Stat(blobPath); err != nil || fi.IsDir() {
			return fmt.Errorf("pinned blob %s for asset %q does not exist: %w", shaHex, assetName, err)
		}
	}

	rec := ownerRecord{
		OwnerID:   ownerID,
		Manifest:  manifest,
		UpdatedAt: time.Now().UTC(),
		Pins:      normalizedPins,
	}

	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal owner record: %w", err)
	}

	ownerPath := s.ownerFilePath(safeOwner)
	tmpFile, err := os.CreateTemp(s.ownersDir, ".owner-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp owner file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod owner file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write owner file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync owner file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close owner file: %w", err)
	}

	if err := os.Rename(tmpPath, ownerPath); err != nil {
		return fmt.Errorf("rename owner file: %w", err)
	}
	cleanup = false

	s.cachedPins[ownerID] = maps.Clone(normalizedPins)

	// Run GC
	_ = s.gcLocked(time.Now())

	return nil
}

func (s *RouteSetBlobStore) LoadOwnerManifest(ownerID string) (*SignedRouteSetManifest, map[string]string, error) {
	safeOwner, err := sanitizeOwnerID(ownerID)
	if err != nil {
		return nil, nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, errors.New("blob store is closed")
	}

	rec, err := s.readOwnerRecordLocked(safeOwner)
	if err != nil {
		return nil, nil, err
	}

	return rec.Manifest, maps.Clone(rec.Pins), nil
}

func (s *RouteSetBlobStore) VerifyOfflineOwner(ownerID string, pub ed25519.PublicKey, expectedNetworkID string, now time.Time) (bool, map[string]string, error) {
	safeOwner, err := sanitizeOwnerID(ownerID)
	if err != nil {
		return false, nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, nil, errors.New("blob store is closed")
	}

	verified := false
	defer func() {
		if !verified {
			delete(s.cachedPins, ownerID)
		}
	}()

	rec, err := s.readOwnerRecordLocked(safeOwner)
	if err != nil {
		return false, nil, fmt.Errorf("load owner manifest: %w", err)
	}

	payload, stale, err := VerifyRouteSetManifest(rec.Manifest, pub, expectedNetworkID, now, true)
	if err != nil {
		return false, nil, fmt.Errorf("verify route set manifest: %w", err)
	}

	assetHashes := make(map[string]string, len(payload.Assets))
	for _, asset := range payload.Assets {
		assetHashes[asset.Name] = strings.ToLower(strings.TrimSpace(asset.SHA256))
	}

	verifiedPins := make(map[string]string, len(rec.Pins))
	for assetName, rawSha := range rec.Pins {
		if !IsValidRouteSetAssetName(assetName) {
			return false, nil, fmt.Errorf("invalid pinned asset name %q", assetName)
		}
		shaHex := strings.ToLower(strings.TrimSpace(rawSha))
		if len(shaHex) != 64 {
			return false, nil, fmt.Errorf("invalid pinned sha256 for asset %q", assetName)
		}
		expectedSha, ok := assetHashes[assetName]
		if !ok || expectedSha != shaHex {
			return false, nil, fmt.Errorf("pinned hash mismatch for asset %q against signed manifest", assetName)
		}
		blobPath := filepath.Join(s.blobsDir, shaHex)
		if err := verifyBlobFileSHA256(blobPath, shaHex); err != nil {
			return false, nil, fmt.Errorf("verify blob for asset %q (%s): %w", assetName, shaHex, err)
		}
		verifiedPins[assetName] = shaHex
	}

	s.cachedPins[ownerID] = maps.Clone(verifiedPins)
	verified = true

	return stale, maps.Clone(verifiedPins), nil
}

func (s *RouteSetBlobStore) Resolve(ownerID, assetName string) (string, bool) {
	if !IsValidRouteSetAssetName(assetName) {
		return "", false
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", false
	}
	pins, ok := s.cachedPins[ownerID]
	if !ok {
		s.mu.Unlock()
		return "", false
	}
	shaHex, ok := pins[assetName]
	s.mu.Unlock()
	if !ok {
		return "", false
	}

	blobPath := filepath.Join(s.blobsDir, shaHex)
	if fi, err := os.Stat(blobPath); err != nil || fi.IsDir() {
		return "", false
	}

	return blobPath, true
}

func (s *RouteSetBlobStore) ResolverFor(ownerID string) func(assetName string) (string, bool) {
	return func(assetName string) (string, bool) {
		return s.Resolve(ownerID, assetName)
	}
}

func (s *RouteSetBlobStore) RemoveOwner(ownerID string) error {
	safeOwner, err := sanitizeOwnerID(ownerID)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.cachedPins, ownerID)

	ownerPath := s.ownerFilePath(safeOwner)
	if err := os.Remove(ownerPath); err != nil && !os.IsNotExist(err) {
		return err
	}

	return s.gcLocked(time.Now())
}

func (s *RouteSetBlobStore) PruneOwners(activeOwnerIDs []string) error {
	activeMap := make(map[string]bool)
	for _, id := range activeOwnerIDs {
		activeMap[id] = true
	}

	entries, err := os.ReadDir(s.ownersDir)
	if err != nil {
		return fmt.Errorf("read owners dir: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		ownerID := strings.TrimSuffix(entry.Name(), ".json")
		if !activeMap[ownerID] {
			if err := s.RemoveOwner(ownerID); err != nil {
				return fmt.Errorf("remove owner %s: %w", ownerID, err)
			}
		}
	}

	return nil
}

func (s *RouteSetBlobStore) GC(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gcLocked(now)
}

func (s *RouteSetBlobStore) gcLocked(now time.Time) error {

	if s.closed {
		return nil
	}

	// Gather all pinned blobs across all owner records
	referencedBlobs := make(map[string]bool)
	entries, err := os.ReadDir(s.ownersDir)
	if err != nil {
		return fmt.Errorf("read owners dir for gc: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.ownersDir, entry.Name()))
		if err != nil {
			continue
		}
		var rec ownerRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			continue
		}
		for _, shaHex := range rec.Pins {
			referencedBlobs[strings.ToLower(strings.TrimSpace(shaHex))] = true
		}
	}

	blobEntries, err := os.ReadDir(s.blobsDir)
	if err != nil {
		return fmt.Errorf("read blobs dir for gc: %w", err)
	}

	for _, entry := range blobEntries {
		if entry.IsDir() {
			continue
		}
		shaHex := strings.ToLower(entry.Name())
		if referencedBlobs[shaHex] {
			continue
		}
		if s.inFlight[shaHex] > 0 {
			continue
		}

		blobPath := filepath.Join(s.blobsDir, entry.Name())
		fi, err := entry.Info()
		if err != nil {
			continue
		}

		if now.Sub(fi.ModTime()) > s.gracePeriod {
			_ = os.Remove(blobPath)
		}
	}

	return nil
}

func (s *RouteSetBlobStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}
