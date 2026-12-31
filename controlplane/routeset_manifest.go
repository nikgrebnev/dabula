package controlplane

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"
)

const RouteSetManifestDomainPrefix = "dabula-routeset-manifest-v1\n"

var (
	ErrInvalidRouteSetManifest = errors.New("invalid route set manifest")
	ErrRouteSetExpired         = errors.New("route set manifest has expired")
	ErrRouteSetWrongNetwork    = errors.New("route set manifest network_id does not match expected network")
)

var routeSetAssetNameRegexp = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type RouteSetManifestAsset struct {
	Name      string `json:"name"`
	Type      string `json:"type"`       // "cidr" | "mmdb"
	SHA256    string `json:"sha256"`     // hex lowercase uncompressed blob sha256
	SHA256Gz  string `json:"sha256_gz"`  // hex lowercase gzip wire sha256
	SizeBytes int64  `json:"size_bytes"` // uncompressed size
	GzBytes   int64  `json:"gz_bytes"`   // gzipped wire size
}

type RouteSetManifestPayload struct {
	NetworkID   string                  `json:"network_id"`
	ManifestRev uint64                  `json:"manifest_rev"`
	GeneratedAt time.Time               `json:"generated_at"`
	ExpiresAt   time.Time               `json:"expires_at"`
	Assets      []RouteSetManifestAsset `json:"assets"`
}

type SignedRouteSetManifest struct {
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"`
}

func IsValidRouteSetAssetName(name string) bool {
	return routeSetAssetNameRegexp.MatchString(name)
}

func SignRouteSetManifest(payload RouteSetManifestPayload, priv ed25519.PrivateKey) (*SignedRouteSetManifest, error) {
	if payload.NetworkID == "" {
		return nil, errors.New("route set manifest network_id cannot be empty")
	}
	if payload.ManifestRev == 0 {
		return nil, errors.New("route set manifest_rev must be greater than zero")
	}
	if payload.ExpiresAt.IsZero() {
		return nil, errors.New("route set expires_at cannot be zero")
	}
	if payload.Assets == nil {
		payload.Assets = []RouteSetManifestAsset{}
	} else {
		// Sort assets by Name
		sort.Slice(payload.Assets, func(i, j int) bool {
			return payload.Assets[i].Name < payload.Assets[j].Name
		})
	}

	for _, asset := range payload.Assets {
		if !IsValidRouteSetAssetName(asset.Name) {
			return nil, fmt.Errorf("invalid route set asset name %q", asset.Name)
		}
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal route set manifest payload: %w", err)
	}

	sigData := append([]byte(RouteSetManifestDomainPrefix), payloadBytes...)
	sig := ed25519.Sign(priv, sigData)

	return &SignedRouteSetManifest{
		Payload:   json.RawMessage(payloadBytes),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

func VerifyRouteSetManifest(m *SignedRouteSetManifest, pub ed25519.PublicKey, expectedNetworkID string, now time.Time, allowExpired bool) (*RouteSetManifestPayload, bool, error) {
	if m == nil {
		return nil, false, errors.New("nil signed route set manifest")
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, false, ErrInvalidPublicKey
	}

	sigBytes, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil {
		return nil, false, fmt.Errorf("decode route set manifest signature: %w", err)
	}

	sigData := append([]byte(RouteSetManifestDomainPrefix), m.Payload...)
	if !ed25519.Verify(pub, sigData, sigBytes) {
		return nil, false, ErrInvalidSignature
	}

	var payload RouteSetManifestPayload
	if err := json.Unmarshal(m.Payload, &payload); err != nil {
		return nil, false, fmt.Errorf("unmarshal route set manifest payload: %w", err)
	}

	if expectedNetworkID != "" && payload.NetworkID != expectedNetworkID {
		return nil, false, ErrRouteSetWrongNetwork
	}
	if payload.ManifestRev == 0 {
		return nil, false, errors.New("route set manifest_rev must be greater than zero")
	}
	if payload.ExpiresAt.IsZero() {
		return nil, false, errors.New("route set expires_at cannot be zero")
	}

	// Validate assets
	seenNames := make(map[string]bool)
	for _, asset := range payload.Assets {
		if !IsValidRouteSetAssetName(asset.Name) {
			return nil, false, fmt.Errorf("invalid asset name %q", asset.Name)
		}
		if seenNames[asset.Name] {
			return nil, false, fmt.Errorf("duplicate asset name %q", asset.Name)
		}
		seenNames[asset.Name] = true

		if len(asset.SHA256) != 64 {
			return nil, false, fmt.Errorf("invalid sha256 hex length for asset %q", asset.Name)
		}
		for _, r := range asset.SHA256 {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
				return nil, false, fmt.Errorf("invalid sha256 hex char for asset %q", asset.Name)
			}
		}
	}

	expired := false
	if !now.IsZero() && now.After(payload.ExpiresAt) {
		expired = true
		if !allowExpired {
			return nil, true, ErrRouteSetExpired
		}
	}

	return &payload, expired, nil
}
