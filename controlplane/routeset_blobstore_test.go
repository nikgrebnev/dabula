package controlplane

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRouteSetManifestSignAndVerify(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	now := time.Now()
	payload := RouteSetManifestPayload{
		NetworkID:   "net-1",
		ManifestRev: 1,
		GeneratedAt: now,
		ExpiresAt:   now.Add(time.Hour),
		Assets: []RouteSetManifestAsset{
			{Name: "zone-b", Type: "cidr", SHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", SizeBytes: 100},
			{Name: "zone-a", Type: "mmdb", SHA256: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce", SizeBytes: 200},
		},
	}

	signed, err := SignRouteSetManifest(payload, priv)
	require.NoError(t, err)
	require.NotNil(t, signed)

	// Verify valid
	verified, stale, err := VerifyRouteSetManifest(signed, pub, "net-1", now, false)
	require.NoError(t, err)
	assert.False(t, stale)
	require.NotNil(t, verified)
	// Check sorting of assets by Name
	assert.Equal(t, "zone-a", verified.Assets[0].Name)
	assert.Equal(t, "zone-b", verified.Assets[1].Name)

	// Wrong network ID
	_, _, err = VerifyRouteSetManifest(signed, pub, "wrong-net", now, false)
	require.ErrorIs(t, err, ErrRouteSetWrongNetwork)

	// Expired rejected when allowExpired=false
	future := now.Add(2 * time.Hour)
	_, _, err = VerifyRouteSetManifest(signed, pub, "net-1", future, false)
	require.ErrorIs(t, err, ErrRouteSetExpired)

	// Expired accepted when allowExpired=true with stale=true
	verifiedStale, stale, err := VerifyRouteSetManifest(signed, pub, "net-1", future, true)
	require.NoError(t, err)
	assert.True(t, stale)
	assert.NotNil(t, verifiedStale)

	// Tampered payload
	tampered := *signed
	tampered.Payload[0] ^= 0xff
	_, _, err = VerifyRouteSetManifest(&tampered, pub, "net-1", now, false)
	require.ErrorIs(t, err, ErrInvalidSignature)
}

func TestRouteSetBlobStoreIsolationAndGC(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "routeset-test-*")
	require.NoError(t, err)
	defer os.RemoveAll(tmpDir)

	store, err := NewRouteSetBlobStore(tmpDir)
	require.NoError(t, err)
	store.SetGracePeriod(10 * time.Millisecond)

	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	now := time.Now()
	blobData := []byte("hello route set blob data")
	sum := sha256.Sum256(blobData)
	blobSha := hex.EncodeToString(sum[:])

	// PutBlob with correct data & sha
	blobPath, err := store.PutBlob(blobSha, blobData)
	require.NoError(t, err)
	assert.FileExists(t, blobPath)

	// PutBlob with incorrect sha mismatch
	_, err = store.PutBlob("0000000000000000000000000000000000000000000000000000000000000000", blobData)
	require.Error(t, err)

	// Commit Owner A manifest & pins
	manifestA := RouteSetManifestPayload{
		NetworkID:   "net-1",
		ManifestRev: 1,
		GeneratedAt: now,
		ExpiresAt:   now.Add(time.Hour),
		Assets: []RouteSetManifestAsset{
			{Name: "asset1", Type: "cidr", SHA256: blobSha, SizeBytes: int64(len(blobData))},
		},
	}
	signedA, err := SignRouteSetManifest(manifestA, priv)
	require.NoError(t, err)

	err = store.CommitOwnerManifest("ownerA", signedA, map[string]string{"asset1": blobSha})
	require.NoError(t, err)

	// Cross-owner isolation: Owner B should not resolve asset1 owned by ownerA
	_, ok := store.Resolve("ownerB", "asset1")
	assert.False(t, ok)

	// Owner A resolves successfully
	p, ok := store.Resolve("ownerA", "asset1")
	assert.True(t, ok)
	assert.Equal(t, blobPath, p)

	// Commit Owner B manifest sharing the same blob
	manifestB := RouteSetManifestPayload{
		NetworkID:   "net-1",
		ManifestRev: 1,
		GeneratedAt: now,
		ExpiresAt:   now.Add(time.Hour),
		Assets: []RouteSetManifestAsset{
			{Name: "asset2", Type: "cidr", SHA256: blobSha, SizeBytes: int64(len(blobData))},
		},
	}
	signedB, err := SignRouteSetManifest(manifestB, priv)
	require.NoError(t, err)

	err = store.CommitOwnerManifest("ownerB", signedB, map[string]string{"asset2": blobSha})
	require.NoError(t, err)

	// Remove Owner A -> Blob should still exist because Owner B references it
	err = store.RemoveOwner("ownerA")
	require.NoError(t, err)
	assert.FileExists(t, blobPath)

	// Remove Owner B -> Blob should be eligible for GC after grace period
	err = store.RemoveOwner("ownerB")
	require.NoError(t, err)

	// Wait for grace period
	time.Sleep(25 * time.Millisecond)
	err = store.GC(time.Now())
	require.NoError(t, err)
	assert.NoFileExists(t, blobPath)

	_ = pub
}

func TestPinInFlightAndVerifyOfflineOwner(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "routeset-test-*")
	require.NoError(t, err)
	defer os.RemoveAll(tmpDir)

	store, err := NewRouteSetBlobStore(tmpDir)
	require.NoError(t, err)
	store.SetGracePeriod(5 * time.Millisecond)

	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	now := time.Now()
	blobData := []byte("inflight test data")
	sum := sha256.Sum256(blobData)
	blobSha := hex.EncodeToString(sum[:])

	// Pin in flight before writing blob
	unpin := store.PinInFlight(blobSha)

	// Run GC while in flight — blob not written yet, but GC should not fail
	err = store.GC(now.Add(time.Hour))
	require.NoError(t, err)

	unpin()

	// Write blob
	_, err = store.PutBlob(blobSha, blobData)
	require.NoError(t, err)

	manifest := RouteSetManifestPayload{
		NetworkID:   "net-1",
		ManifestRev: 1,
		GeneratedAt: now,
		ExpiresAt:   now.Add(time.Hour),
		Assets: []RouteSetManifestAsset{
			{Name: "myasset", Type: "cidr", SHA256: blobSha, SizeBytes: int64(len(blobData))},
		},
	}
	signed, err := SignRouteSetManifest(manifest, priv)
	require.NoError(t, err)

	err = store.CommitOwnerManifest("owner1", signed, map[string]string{"myasset": blobSha})
	require.NoError(t, err)

	// Verify offline owner with future time (expired manifest allowed via VerifyOfflineOwner internals)
	future := now.Add(2 * time.Hour)
	stale, pins, err := store.VerifyOfflineOwner("owner1", pub, "net-1", future)
	require.NoError(t, err)
	assert.True(t, stale)
	assert.Contains(t, pins, "myasset")

	// Prune owners
	err = store.PruneOwners([]string{"otherOwner"})
	require.NoError(t, err)

	// owner1 should be removed
	_, _, err = store.LoadOwnerManifest("owner1")
	require.Error(t, err)
}

func TestRouteSetBlobStoreTamperedPinsAndCorruptBlob(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewRouteSetBlobStore(tmpDir)
	require.NoError(t, err)

	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	now := time.Now().UTC()
	goodData := []byte("valid-route-set-payload")
	goodSum := sha256.Sum256(goodData)
	goodSha := hex.EncodeToString(goodSum[:])

	evilData := []byte("evil-route-set-payload!") // same length as goodData
	require.Equal(t, len(goodData), len(evilData))
	evilSum := sha256.Sum256(evilData)
	evilSha := hex.EncodeToString(evilSum[:])

	blobPath, err := store.PutBlob(goodSha, goodData)
	require.NoError(t, err)

	// Corrupt blob on disk keeping exact same file size; PutBlob must verify SHA-256 and overwrite.
	require.NoError(t, os.WriteFile(blobPath, evilData, 0600))
	repairedPath, err := store.PutBlob(goodSha, goodData)
	require.NoError(t, err)
	assert.Equal(t, blobPath, repairedPath)
	repairedBytes, err := os.ReadFile(repairedPath)
	require.NoError(t, err)
	assert.Equal(t, goodData, repairedBytes)

	// Put evil blob so it exists on disk for pin-swap attack test.
	_, err = store.PutBlob(evilSha, evilData)
	require.NoError(t, err)

	manifest := RouteSetManifestPayload{
		NetworkID:   "net-1",
		ManifestRev: 1,
		GeneratedAt: now,
		ExpiresAt:   now.Add(time.Hour),
		Assets: []RouteSetManifestAsset{
			{Name: "myasset", Type: "cidr", SHA256: goodSha, SizeBytes: int64(len(goodData))},
		},
	}
	signed, err := SignRouteSetManifest(manifest, priv)
	require.NoError(t, err)
	require.NoError(t, store.CommitOwnerManifest("owner1", signed, map[string]string{"myasset": goodSha}))

	// Fresh store must NOT resolve unverified pins even after LoadOwnerManifest.
	freshStore, err := NewRouteSetBlobStore(tmpDir)
	require.NoError(t, err)
	_, _, err = freshStore.LoadOwnerManifest("owner1")
	require.NoError(t, err)
	_, ok := freshStore.Resolve("owner1", "myasset")
	assert.False(t, ok, "LoadOwnerManifest must not populate verified Resolve cache")

	// VerifyOfflineOwner verifies manifest + pins + blobs and populates Resolve cache.
	_, verifiedPins, err := freshStore.VerifyOfflineOwner("owner1", pub, "net-1", now)
	require.NoError(t, err)
	assert.Equal(t, goodSha, verifiedPins["myasset"])
	resolvedPath, ok := freshStore.Resolve("owner1", "myasset")
	assert.True(t, ok)
	assert.Equal(t, blobPath, resolvedPath)

	// Mutating returned pins map must not affect internal cache.
	verifiedPins["myasset"] = evilSha
	resolvedAgain, ok := freshStore.Resolve("owner1", "myasset")
	assert.True(t, ok)
	assert.Equal(t, blobPath, resolvedAgain)

	// Tamper ownerRecord.Pins on disk to point to evilSha (which is valid on disk, but not in signed manifest).
	ownerFile := filepath.Join(tmpDir, "owners", "owner1.json")
	rawOwner, err := os.ReadFile(ownerFile)
	require.NoError(t, err)
	var rec ownerRecord
	require.NoError(t, json.Unmarshal(rawOwner, &rec))
	rec.Pins["myasset"] = evilSha
	tamperedRaw, err := json.Marshal(rec)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(ownerFile, tamperedRaw, 0600))

	// VerifyOfflineOwner must fail AND evict stale cachedPins so Resolve returns false.
	_, _, err = freshStore.VerifyOfflineOwner("owner1", pub, "net-1", now)
	require.Error(t, err)
	require.ErrorContains(t, err, "pinned hash mismatch")
	_, ok = freshStore.Resolve("owner1", "myasset")
	assert.False(t, ok, "failed VerifyOfflineOwner must clear cachedPins and cause Resolve to return false")
}
