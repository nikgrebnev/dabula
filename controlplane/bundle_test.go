package controlplane

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBundleVerifyForNodeWithKeysAt(t *testing.T) {
	pub1, priv1, err := GenerateSigningKeyPair()
	require.NoError(t, err)
	pub2, priv2, err := GenerateSigningKeyPair()
	require.NoError(t, err)
	otherPub, _, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	b := &SignedConfigBundle{
		Rev:       10,
		NetworkID: "mesh-1",
		NodeID:    "node-1",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Hour),
		Hot: HotConfigPatch{
			DefaultAction: "exit",
		},
	}
	require.NoError(t, b.Sign(priv2))

	// Primary + backup key list verifies bundle signed by backup key.
	require.NoError(t, b.VerifyForNodeWithKeysAt([]ed25519.PublicKey{pub1, pub2}, "mesh-1", "node-1", 9, now))
	require.NoError(t, b.VerifyForNodeAt(pub2, "mesh-1", "node-1", 9, now))

	// Wrong key list fails with ErrInvalidSignature.
	err = b.VerifyForNodeWithKeysAt([]ed25519.PublicKey{pub1, otherPub}, "mesh-1", "node-1", 9, now)
	require.ErrorIs(t, err, ErrInvalidSignature)

	// Empty key list fails with ErrInvalidPublicKey.
	err = b.VerifyForNodeWithKeysAt(nil, "mesh-1", "node-1", 9, now)
	require.ErrorIs(t, err, ErrInvalidPublicKey)

	// Re-sign with primary key and verify with same rotation key set.
	require.NoError(t, b.Sign(priv1))
	require.NoError(t, b.VerifyForNodeWithKeysAt([]ed25519.PublicKey{pub1, pub2}, "mesh-1", "node-1", 9, now))
}

func TestBundleCanonicalPayloadPreservesLegacyBytes(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	b := &SignedConfigBundle{
		Rev:       5,
		NetworkID: "mesh-1",
		NodeID:    "node-1",
		IssuedAt:  now,
		Hot:       HotConfigPatch{Relays: []string{"10.100.0.1"}},
		BinaryTarget: &BinaryTarget{
			Version: "1.12.0",
			SHA256:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			URL:     "/api/cp/sync/bin/linux/amd64",
		},
	}

	payload, err := b.CanonicalPayload()
	require.NoError(t, err)
	raw := string(payload)
	require.NotContains(t, raw, "allow_downgrade")
	require.NotContains(t, raw, "runtime_policy")

	// AllowDowngrade=true and RuntimePolicy!=nil must both be covered by CanonicalPayload.
	b.BinaryTarget.AllowDowngrade = true
	b.RuntimePolicy = &RuntimePolicy{
		PolicyRev:         7,
		DefaultAction:     "exit",
		AlwaysOnDefault:   boolPtr(true),
		KillswitchDefault: boolPtr(true),
		ForceApply:        true,
	}
	payload2, err := b.CanonicalPayload()
	require.NoError(t, err)
	require.Contains(t, string(payload2), `"allow_downgrade":true`)
	require.Contains(t, string(payload2), `"runtime_policy":{`)

	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)
	require.NoError(t, b.Sign(priv))

	wire, err := json.Marshal(b)
	require.NoError(t, err)
	var decoded SignedConfigBundle
	require.NoError(t, json.Unmarshal(wire, &decoded))
	require.NoError(t, decoded.VerifyForNodeAt(pub, "mesh-1", "node-1", 4, now))
	require.True(t, decoded.BinaryTarget.AllowDowngrade)
	require.NotNil(t, decoded.RuntimePolicy)
	require.Equal(t, uint64(7), decoded.RuntimePolicy.PolicyRev)
	require.True(t, decoded.RuntimePolicy.ForceApply)
}
