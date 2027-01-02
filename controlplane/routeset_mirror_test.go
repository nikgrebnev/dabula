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
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func buildMinimalTestMMDB(t *testing.T, v4Prefix netip.Prefix, isoCode string) []byte {
	t.Helper()
	// Minimal valid IPv4-only MMDB (record_size=24, node_count=32, 1 prefix mapped to country record).
	// Encode 1-node or multi-node trie up to prefix bits.
	type node struct{ l, r int }
	nodes := []node{{-1, -1}}

	addr := v4Prefix.Addr().As4()
	bits := v4Prefix.Bits()
	rec := encodeTestMMDBMap([]testMMDBKV{
		{"country", encodeTestMMDBMap([]testMMDBKV{{"iso_code", encodeTestMMDBString(isoCode)}})},
	})
	dataOff := 0

	cur := 0
	for d := 0; d < bits-1; d++ {
		bit := (addr[d>>3] >> (7 - (d & 7))) & 1
		var next int
		if bit == 1 {
			if nodes[cur].r < 0 {
				next = len(nodes)
				nodes = append(nodes, node{-1, -1})
				nodes[cur].r = next
			} else {
				next = nodes[cur].r
			}
		} else {
			if nodes[cur].l < 0 {
				next = len(nodes)
				nodes = append(nodes, node{-1, -1})
				nodes[cur].l = next
			} else {
				next = nodes[cur].l
			}
		}
		cur = next
	}
	lastBit := (addr[(bits-1)>>3] >> (7 - ((bits - 1) & 7))) & 1
	if lastBit == 1 {
		nodes[cur].r = -dataOff - 2
	} else {
		nodes[cur].l = -dataOff - 2
	}

	nodeCount := uint32(len(nodes))
	encPtr := func(v int) [3]byte {
		var u uint32
		switch {
		case v == -1:
			u = nodeCount
		case v >= 0:
			u = uint32(v)
		default:
			u = nodeCount + 16 + uint32(-(v + 2))
		}
		return [3]byte{byte(u >> 16), byte(u >> 8), byte(u)}
	}

	var out bytes.Buffer
	for _, n := range nodes {
		l := encPtr(n.l)
		r := encPtr(n.r)
		out.Write(l[:])
		out.Write(r[:])
	}
	out.Write(make([]byte, 16))
	out.Write(rec)
	out.WriteString("\xab\xcd\xefMaxMind.com")
	out.Write(encodeTestMMDBMap([]testMMDBKV{
		{"node_count", encodeTestMMDBUint(6, uint64(nodeCount))},
		{"record_size", encodeTestMMDBUint(5, 24)},
		{"ip_version", encodeTestMMDBUint(5, 4)},
		{"binary_format_major_version", encodeTestMMDBUint(5, 2)},
		{"binary_format_minor_version", encodeTestMMDBUint(5, 0)},
		{"database_type", encodeTestMMDBString("TestGeoIP2")},
		{"description", encodeTestMMDBMap([]testMMDBKV{{"en", encodeTestMMDBString("Test DB")}})},
		{"languages", encodeTestMMDBArray([][]byte{encodeTestMMDBString("en")})},
		{"build_epoch", encodeTestMMDBUint(9, 1)},
	}))
	return out.Bytes()
}

type testMMDBKV struct {
	k string
	v []byte
}

func encodeTestMMDBHeader(typ byte, size int) []byte {
	var ctrl byte
	var extra []byte
	switch {
	case size < 29:
		ctrl = byte(size)
	case size < 285:
		ctrl = 29
		extra = []byte{byte(size - 29)}
	default:
		ctrl = 30
		s := size - 285
		extra = []byte{byte(s >> 8), byte(s)}
	}
	if typ < 8 {
		return append([]byte{(typ << 5) | ctrl}, extra...)
	}
	return append([]byte{ctrl, typ - 7}, extra...)
}

func encodeTestMMDBString(s string) []byte {
	return append(encodeTestMMDBHeader(2, len(s)), s...)
}

func encodeTestMMDBUint(typ byte, v uint64) []byte {
	var buf [8]byte
	i := 8
	for v > 0 {
		i--
		buf[i] = byte(v)
		v >>= 8
	}
	return append(encodeTestMMDBHeader(typ, 8-i), buf[i:]...)
}

func encodeTestMMDBMap(entries []testMMDBKV) []byte {
	out := encodeTestMMDBHeader(7, len(entries))
	for _, e := range entries {
		out = append(out, encodeTestMMDBString(e.k)...)
		out = append(out, e.v...)
	}
	return out
}

func encodeTestMMDBArray(items [][]byte) []byte {
	out := encodeTestMMDBHeader(11, len(items))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func gzipBytesForTest(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write(raw)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

type testTarEntry struct {
	hdr  tar.Header
	body []byte
}

func buildRawTarHeader(name string, typeflag byte, size int64) [512]byte {
	var blk [512]byte
	copy(blk[0:100], name)
	copy(blk[100:108], "0000644\x00")
	copy(blk[108:116], "0000000\x00")
	copy(blk[116:124], "0000000\x00")
	copy(blk[124:136], fmt.Sprintf("%011o\x00", size))
	copy(blk[136:148], "00000000000\x00")
	for i := 148; i < 156; i++ {
		blk[i] = ' '
	}
	blk[156] = typeflag
	copy(blk[257:263], "ustar\x00")
	copy(blk[263:265], "00")
	var sum int
	for _, b := range blk {
		sum += int(b)
	}
	copy(blk[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return blk
}

func tarGzBytesForTest(t *testing.T, entries []testTarEntry) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, ent := range entries {
		h := ent.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(ent.body))
		}
		if len(h.PAXRecords) > 0 && h.Format == tar.FormatUnknown {
			h.Format = tar.FormatPAX
		}
		require.NoError(t, tw.WriteHeader(&h))
		if len(ent.body) > 0 && h.Typeflag == tar.TypeReg {
			_, err := tw.Write(ent.body)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return gzipBytesForTest(t, tarBuf.Bytes())
}

func makeMirrorTestTopology(sources map[string]RouteSetSourceSpec) *Topology {
	return &Topology{
		Version: SchemaVersion,
		Rev:     1,
		Network: NetworkConfig{
			Name:      "mirror-net",
			CIDR:      "10.100.0.0/16",
			DNSDomain: "mesh",
		},
		RouteSetSources: sources,
		Nodes: []NodeSpec{
			{
				ID:              "lh-1",
				Name:            "lh-1",
				VPNIP:           "10.100.0.1",
				Role:            "lighthouse",
				AmLighthouse:    boolPtr(true),
				Port:            intPtr(4242),
				PublicEndpoints: []string{"203.0.113.1:4242"},
			},
			{
				ID:    "gw-1",
				Name:  "gw-1",
				VPNIP: "10.100.0.2",
				Role:  "exit",
				Port:  intPtr(4243),
			},
			{
				ID:      "revoked-1",
				Name:    "revoked-1",
				VPNIP:   "10.100.0.99",
				Role:    "desktop",
				Revoked: true,
			},
		},
	}
}

func TestRouteSetMirror_GzTarGzValidationAndArchiveRejection(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	mmdbBytes := buildMinimalTestMMDB(t, netip.MustParsePrefix("198.51.100.0/24"), "RU")
	cidrText := []byte("# comment\n203.0.113.0/24\n198.51.100.0/25\n")

	var mu sync.Mutex
	archiveMode := "valid"
	var gotAuthHeader string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mode := archiveMode
		mu.Unlock()

		switch r.URL.Path {
		case "/cidrs.txt.gz":
			mu.Lock()
			gotAuthHeader = r.Header.Get("Authorization")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzipBytesForTest(t, cidrText))
		case "/geo.tar.gz":
			var payload []byte
			switch mode {
			case "valid":
				payload = tarGzBytesForTest(t, []testTarEntry{
					{hdr: tar.Header{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "v1"}}, body: []byte("comment=v1\n")},
					{hdr: tar.Header{Name: "GeoLite2_20261231/", Typeflag: tar.TypeDir, Mode: 0755}},
					{hdr: tar.Header{Name: "GeoLite2_20261231/GeoLite2-Country.mmdb", Typeflag: tar.TypeReg, Mode: 0644}, body: mmdbBytes},
				})
			case "traversal":
				payload = tarGzBytesForTest(t, []testTarEntry{
					{hdr: tar.Header{Name: "../evil.mmdb", Typeflag: tar.TypeReg, Mode: 0644}, body: mmdbBytes},
				})
			case "symlink":
				payload = tarGzBytesForTest(t, []testTarEntry{
					{hdr: tar.Header{Name: "link.mmdb", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0777}},
				})
			case "sparse_pax":
				paxLine := func(kv string) string {
					l := len(kv) + 3
					for {
						s := fmt.Sprintf("%d %s\n", l, kv)
						if len(s) == l {
							return s
						}
						l = len(s)
					}
				}
				paxBody := []byte(paxLine("GNU.sparse.major=1") + paxLine("GNU.sparse.minor=0"))
				var rawTar bytes.Buffer
				hdrX := buildRawTarHeader("PaxHeader/sparse.mmdb", tar.TypeXHeader, int64(len(paxBody)))
				rawTar.Write(hdrX[:])
				rawTar.Write(paxBody)
				if rem := len(paxBody) % 512; rem != 0 {
					rawTar.Write(make([]byte, 512-rem))
				}
				hdrF := buildRawTarHeader("sparse.mmdb", tar.TypeReg, int64(len(mmdbBytes)))
				rawTar.Write(hdrF[:])
				rawTar.Write(mmdbBytes)
				if rem := len(mmdbBytes) % 512; rem != 0 {
					rawTar.Write(make([]byte, 512-rem))
				}
				rawTar.Write(make([]byte, 1024))
				payload = gzipBytesForTest(t, rawTar.Bytes())
			case "sparse_gnu":
				var rawTar bytes.Buffer
				hdrS := buildRawTarHeader("sparse.mmdb", tar.TypeGNUSparse, int64(len(mmdbBytes)))
				rawTar.Write(hdrS[:])
				rawTar.Write(mmdbBytes)
				if rem := len(mmdbBytes) % 512; rem != 0 {
					rawTar.Write(make([]byte, 512-rem))
				}
				rawTar.Write(make([]byte, 1024))
				payload = gzipBytesForTest(t, rawTar.Bytes())
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/bad-default.txt.gz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzipBytesForTest(t, []byte("0.0.0.0/1\n128.0.0.0/1\n")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dir := t.TempDir()
	credsFile := filepath.Join(dir, "creds.yaml")
	require.NoError(t, os.WriteFile(credsFile, []byte("UPSTREAM_AUTH: test-secret-bearer\n"), 0600))

	store := NewStore(dir)
	topo := makeMirrorTestTopology(map[string]RouteSetSourceSpec{
		"ru-cidrs": {
			Type:        "cidr",
			URL:         upstream.URL + "/cidrs.txt.gz",
			AuthEnv:     "UPSTREAM_AUTH",
			Format:      "gz",
			MinPrefixes: 2,
			MaxPrefixes: 10,
		},
		"geoip": {
			Type:         "mmdb",
			URL:          upstream.URL + "/geo.tar.gz",
			Format:       "tar.gz",
			MustMatch:    []string{"198.51.100.42=RU"},
			MustNotMatch: []string{"203.0.113.1=RU"},
		},
	})
	_, err = store.Save(topo)
	require.NoError(t, err)

	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	mirrorDir := filepath.Join(dir, "route_sets_mirror")
	mirror, err := NewRouteSetMirror(RouteSetMirrorConfig{
		Store:                store,
		Dir:                  mirrorDir,
		SigningKey:           priv,
		CredsPath:            credsFile,
		Now:                  func() time.Time { return now },
		AllowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, mirror.RefreshOnce(context.Background()))
	mu.Lock()
	require.Equal(t, "Bearer test-secret-bearer", gotAuthHeader)
	mu.Unlock()

	manifestJSON, etag, ok := mirror.ManifestBytes()
	require.True(t, ok)
	require.NotEmpty(t, etag)

	var signed SignedRouteSetManifest
	require.NoError(t, json.Unmarshal(manifestJSON, &signed))
	payload, stale, err := VerifyRouteSetManifest(&signed, pub, "mirror-net", now, false)
	require.NoError(t, err)
	require.False(t, stale)
	require.Len(t, payload.Assets, 2)

	// Verify asset hashes and gzip wire stream.
	rc, size, gzETag, ok := mirror.OpenAssetGz("ru-cidrs")
	require.True(t, ok)
	gzWire, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	require.Equal(t, size, int64(len(gzWire)))
	gzSum := sha256.Sum256(gzWire)
	require.Equal(t, `"`+hex.EncodeToString(gzSum[:])+`"`, gzETag)

	// Reject bad archives while preserving previously published valid geoip asset.
	for _, badMode := range []string{"traversal", "symlink", "sparse_pax", "sparse_gnu"} {
		t.Run("reject_"+badMode, func(t *testing.T) {
			mu.Lock()
			archiveMode = badMode
			mu.Unlock()
			refreshErr := mirror.RefreshOnce(context.Background())
			require.Error(t, refreshErr)

			rcStill, _, _, stillOK := mirror.OpenAssetGz("geoip")
			require.True(t, stillOK)
			require.NoError(t, rcStill.Close())
		})
	}

	// Reject /0 split-default CIDR without publishing.
	topo.RouteSetSources["bad-default"] = RouteSetSourceSpec{
		Type:   "cidr",
		URL:    upstream.URL + "/bad-default.txt.gz",
		Format: "gz",
	}
	_, err = store.Save(topo)
	require.NoError(t, err)

	mu.Lock()
	archiveMode = "valid"
	mu.Unlock()
	refreshErr := mirror.RefreshOnce(context.Background())
	require.Error(t, refreshErr)
	_, _, _, hasBad := mirror.OpenAssetGz("bad-default")
	require.False(t, hasBad)

	// Reject overly permissive creds file (0644).
	require.NoError(t, os.Chmod(credsFile, 0644))
	_, err = NewRouteSetMirror(RouteSetMirrorConfig{
		Store:      store,
		Dir:        mirrorDir,
		SigningKey: priv,
		CredsPath:  credsFile,
	})
	require.Error(t, err)
}

func TestRouteSetMirror_SSRFRedirectAndSanitizeURLError(t *testing.T) {
	// Test sanitizeURLError stripping User, RawQuery, and Fragment recursively.
	innerErr := &url.Error{
		Op:  "Get",
		URL: "https://user:supersecret@example.com/feed.gz?license_key=abc123&token=xyz#frag",
		Err: errors.New("dial failed"),
	}
	outerErr := fmt.Errorf("fetch upstream: %w", &url.Error{
		Op:  "Get",
		URL: "https://admin:pass@redirect.example.com/next?secret=1#top",
		Err: innerErr,
	})
	sanitized := sanitizeURLError(outerErr)
	require.Error(t, sanitized)
	msg := sanitized.Error()
	require.NotContains(t, msg, "supersecret")
	require.NotContains(t, msg, "license_key")
	require.NotContains(t, msg, "abc123")
	require.NotContains(t, msg, "frag")
	require.NotContains(t, msg, "admin:pass")
	require.NotContains(t, msg, "secret=1")
	require.Contains(t, msg, "https://example.com/feed.gz")
	require.Contains(t, msg, "https://redirect.example.com/next")

	// Mixed DNS resolution returning a public IP + private IP must be rejected.
	_, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	dir := t.TempDir()
	store := NewStore(dir)
	topo := makeMirrorTestTopology(map[string]RouteSetSourceSpec{
		"ssrf-cidr": {
			Type: "cidr",
			URL:  "https://mixed.example.test/list.txt",
		},
	})
	_, err = store.Save(topo)
	require.NoError(t, err)

	mirror, err := NewRouteSetMirror(RouteSetMirrorConfig{
		Store:      store,
		Dir:        filepath.Join(dir, "mirror"),
		SigningKey: priv,
		lookupNetIP: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("100.64.1.5"), // CGNAT blocked!
			}, nil
		},
	})
	require.NoError(t, err)
	err = mirror.RefreshOnce(context.Background())
	require.Error(t, err)
	require.ErrorContains(t, err, "CGNAT")

	// Direct IP checks (loopback, private, link-local, ULA, zone ID, 4-in-6 mapped).
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1%eth0",
		"::ffff:10.0.0.1",
	}
	for _, rawIP := range blocked {
		ip := netip.MustParseAddr(rawIP)
		require.Errorf(t, validateRemoteRouteSetIP(ip, false), "expected %s to be blocked", rawIP)
	}
	require.NoError(t, validateRemoteRouteSetIP(netip.MustParseAddr("93.184.216.34"), false))

	// CheckRedirect strips Referer/User and strips Authorization/Cookie/Proxy-Authorization on origin change.
	var targetAuth, targetCookie, targetProxyAuth, targetReferer string
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetAuth = r.Header.Get("Authorization")
		targetCookie = r.Header.Get("Cookie")
		targetProxyAuth = r.Header.Get("Proxy-Authorization")
		targetReferer = r.Header.Get("Referer")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("203.0.113.0/24\n"))
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/final.txt", http.StatusFound)
	}))
	defer redirSrv.Close()

	client := newHardenedRouteSetHTTPClient(true, net.DefaultResolver.LookupNetIP)
	req, err := http.NewRequest(http.MethodGet, redirSrv.URL+"/start.txt", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("Cookie", "session=secret")
	req.Header.Set("Proxy-Authorization", "Basic secret")
	req.Header.Set("Referer", "https://internal.local/admin")
	resp, err := client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Empty(t, targetAuth)
	require.Empty(t, targetCookie)
	require.Empty(t, targetProxyAuth)
	require.Empty(t, targetReferer)
}

func TestRouteSetMirror_MonotonicRevEmptyManifestAndHalfLifeResign(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	dir := t.TempDir()
	store := NewStore(dir)
	topo := makeMirrorTestTopology(nil) // 0 sources
	_, err = store.Save(topo)
	require.NoError(t, err)

	var nowMu sync.Mutex
	curNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	mirrorDir := filepath.Join(dir, "route_sets_mirror")
	m1, err := NewRouteSetMirror(RouteSetMirrorConfig{
		Store:       store,
		Dir:         mirrorDir,
		SigningKey:  priv,
		Now:         nowFn,
		ManifestTTL: 24 * time.Hour,
	})
	require.NoError(t, err)
	require.NoError(t, m1.RefreshOnce(context.Background()))

	b1, _, ok := m1.ManifestBytes()
	require.True(t, ok)
	var s1 SignedRouteSetManifest
	require.NoError(t, json.Unmarshal(b1, &s1))
	p1, _, err := VerifyRouteSetManifest(&s1, pub, "mirror-net", curNow, false)
	require.NoError(t, err)
	require.Empty(t, p1.Assets)
	require.Equal(t, uint64(curNow.Unix()), p1.ManifestRev)

	// Half-life re-sign at +12h.
	nowMu.Lock()
	curNow = curNow.Add(12 * time.Hour)
	nowMu.Unlock()
	require.NoError(t, m1.refreshTick(context.Background(), false))

	b2, _, ok := m1.ManifestBytes()
	require.True(t, ok)
	var s2 SignedRouteSetManifest
	require.NoError(t, json.Unmarshal(b2, &s2))
	p2, _, err := VerifyRouteSetManifest(&s2, pub, "mirror-net", curNow, false)
	require.NoError(t, err)
	require.Greater(t, p2.ManifestRev, p1.ManifestRev)
	require.Equal(t, curNow.Add(24*time.Hour), p2.ExpiresAt)

	// Restart mirror at the EXACT SAME timestamp (no clock advance) -> rev must remain strictly monotonic.
	m2, err := NewRouteSetMirror(RouteSetMirrorConfig{
		Store:       store,
		Dir:         mirrorDir,
		SigningKey:  priv,
		Now:         nowFn,
		ManifestTTL: 24 * time.Hour,
	})
	require.NoError(t, err)
	require.NoError(t, m2.RefreshOnce(context.Background()))

	b3, _, ok := m2.ManifestBytes()
	require.True(t, ok)
	var s3 SignedRouteSetManifest
	require.NoError(t, json.Unmarshal(b3, &s3))
	p3, _, err := VerifyRouteSetManifest(&s3, pub, "mirror-net", curNow, false)
	require.NoError(t, err)
	require.Equal(t, p2.ManifestRev+1, p3.ManifestRev)
}

func TestServerRouteSetEndpointsAndCleanShutdown(t *testing.T) {
	cidrData := []byte("203.0.113.0/24\n198.51.100.0/24\n")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list.txt":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cidrData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dir := t.TempDir()
	store := NewStore(dir)
	topo := makeMirrorTestTopology(map[string]RouteSetSourceSpec{
		"office-cidrs": {
			Type:   "cidr",
			URL:    upstream.URL + "/list.txt",
			Format: "raw",
		},
	})
	_, err := store.Save(topo)
	require.NoError(t, err)

	srv, err := NewServer(ServerConfig{
		Store:                        store,
		AdminToken:                   "admin-secret",
		AllowLoopbackRouteSetForTest: true,
	})
	require.NoError(t, err)
	h := srv.AdminHandler()

	// Admin status & refresh endpoints require admin token.
	rrUnauth := doAdminReq(t, h, http.MethodGet, "/api/cp/route-sets/status", "", nil)
	require.Equal(t, http.StatusUnauthorized, rrUnauth.Code)

	rrRefresh := doAdminReq(t, h, http.MethodPost, "/api/cp/route-sets/refresh", "admin-secret", nil)
	require.Equal(t, http.StatusOK, rrRefresh.Code)

	rrStatus := doAdminReq(t, h, http.MethodGet, "/api/cp/route-sets/status", "admin-secret", nil)
	require.Equal(t, http.StatusOK, rrStatus.Code)
	var st RouteSetMirrorStatus
	require.NoError(t, json.Unmarshal(rrStatus.Body.Bytes(), &st))
	require.Equal(t, 1, st.AssetCount)
	require.Len(t, st.Sources, 1)
	require.Equal(t, "office-cidrs", st.Sources[0].Name)
	require.True(t, st.Sources[0].HasAsset)

	// Method checks -> 405 on topMux.
	newMeshReq := func(method, target string) *http.Request {
		req := httptest.NewRequest(method, target, nil)
		req.RemoteAddr = "10.100.0.2:43210"
		return req
	}

	rrPostManifest := newMeshReq(http.MethodPost, "/api/cp/sync/route-sets/manifest?node_id=gw-1")
	recPostManifest := httptest.NewRecorder()
	h.ServeHTTP(recPostManifest, rrPostManifest)
	require.Equal(t, http.StatusMethodNotAllowed, recPostManifest.Code)

	rrPostFile := newMeshReq(http.MethodPost, "/api/cp/sync/route-sets/files/office-cidrs?node_id=gw-1")
	recPostFile := httptest.NewRecorder()
	h.ServeHTTP(recPostFile, rrPostFile)
	require.Equal(t, http.StatusMethodNotAllowed, recPostFile.Code)

	// Wrong peer IP -> 403.
	reqWrongIP := httptest.NewRequest(http.MethodGet, "/api/cp/sync/route-sets/manifest?node_id=gw-1", nil)
	reqWrongIP.RemoteAddr = "10.100.0.99:43210"
	recWrongIP := httptest.NewRecorder()
	h.ServeHTTP(recWrongIP, reqWrongIP)
	require.Equal(t, http.StatusForbidden, recWrongIP.Code)

	// Revoked node -> 403.
	reqRevoked := newMeshReq(http.MethodGet, "/api/cp/sync/route-sets/manifest?node_id=revoked-1")
	recRevoked := httptest.NewRecorder()
	h.ServeHTTP(recRevoked, reqRevoked)
	require.Equal(t, http.StatusForbidden, recRevoked.Code)

	// Manifest GET -> 200 + valid Ed25519 signature + ETag -> 304.
	reqManifest := newMeshReq(http.MethodGet, "/api/cp/sync/route-sets/manifest?node_id=gw-1")
	recManifest := httptest.NewRecorder()
	h.ServeHTTP(recManifest, reqManifest)
	require.Equal(t, http.StatusOK, recManifest.Code)
	etag := recManifest.Header().Get("ETag")
	require.NotEmpty(t, etag)

	var signed SignedRouteSetManifest
	require.NoError(t, json.Unmarshal(recManifest.Body.Bytes(), &signed))
	payload, _, err := VerifyRouteSetManifest(&signed, srv.PublicKey(), "mirror-net", time.Now().UTC(), false)
	require.NoError(t, err)
	require.Len(t, payload.Assets, 1)
	asset := payload.Assets[0]

	reqManifest304 := newMeshReq(http.MethodGet, "/api/cp/sync/route-sets/manifest?node_id=gw-1")
	reqManifest304.Header.Set("If-None-Match", etag)
	recManifest304 := httptest.NewRecorder()
	h.ServeHTTP(recManifest304, reqManifest304)
	require.Equal(t, http.StatusNotModified, recManifest304.Code)

	// Reject %-encoded paths (%2d and %2F).
	for _, badTarget := range []string{
		"/api/cp/sync/route-sets/files/office%2dcidrs?node_id=gw-1",
		"/api/cp/sync/route-sets/files/office%2Fcidrs?node_id=gw-1",
	} {
		reqBad := newMeshReq(http.MethodGet, badTarget)
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, reqBad)
		require.Equal(t, http.StatusBadRequest, recBad.Code)
	}

	// Download gzip file: Content-Type application/gzip, NO Content-Encoding, SHA-256 verified.
	reqFile := newMeshReq(http.MethodGet, "/api/cp/sync/route-sets/files/office-cidrs?node_id=gw-1")
	recFile := httptest.NewRecorder()
	h.ServeHTTP(recFile, reqFile)
	require.Equal(t, http.StatusOK, recFile.Code)
	require.Equal(t, "application/gzip", recFile.Header().Get("Content-Type"))
	require.Empty(t, recFile.Header().Get("Content-Encoding"))
	fileETag := recFile.Header().Get("ETag")
	require.NotEmpty(t, fileETag)

	gzBytes := recFile.Body.Bytes()
	gzSum := sha256.Sum256(gzBytes)
	require.Equal(t, asset.SHA256Gz, hex.EncodeToString(gzSum[:]))

	gzr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	require.NoError(t, err)
	uncompressed, err := io.ReadAll(gzr)
	require.NoError(t, err)
	require.NoError(t, gzr.Close())
	rawSum := sha256.Sum256(uncompressed)
	require.Equal(t, asset.SHA256, hex.EncodeToString(rawSum[:]))
	require.Equal(t, cidrData, uncompressed)

	// Semaphore full -> 503 + Retry-After: 5 with clean JSON framing (no .gz Content-Length/ETag).
	for i := 0; i < cap(srv.routeSetSem); i++ {
		srv.routeSetSem <- struct{}{}
	}
	reqBusy := newMeshReq(http.MethodGet, "/api/cp/sync/route-sets/files/office-cidrs?node_id=gw-1")
	recBusy := httptest.NewRecorder()
	h.ServeHTTP(recBusy, reqBusy)
	require.Equal(t, http.StatusServiceUnavailable, recBusy.Code)
	require.Equal(t, "5", recBusy.Header().Get("Retry-After"))
	require.Equal(t, "application/json; charset=utf-8", recBusy.Header().Get("Content-Type"))
	require.Empty(t, recBusy.Header().Get("Content-Length"))
	require.Empty(t, recBusy.Header().Get("ETag"))
	var errPayload map[string]string
	require.NoError(t, json.Unmarshal(recBusy.Body.Bytes(), &errPayload))
	require.Equal(t, "too many concurrent route set downloads", errPayload["error"])

	busyTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = "10.100.0.2:43210"
		h.ServeHTTP(w, r)
	}))
	defer busyTS.Close()
	liveReq, err := http.NewRequest(http.MethodGet, busyTS.URL+"/api/cp/sync/route-sets/files/office-cidrs?node_id=gw-1", nil)
	require.NoError(t, err)
	liveResp, err := busyTS.Client().Do(liveReq)
	require.NoError(t, err)
	liveBody, err := io.ReadAll(liveResp.Body)
	require.NoError(t, err)
	require.NoError(t, liveResp.Body.Close())
	require.Equal(t, http.StatusServiceUnavailable, liveResp.StatusCode)
	require.Equal(t, "5", liveResp.Header.Get("Retry-After"))
	var liveErrPayload map[string]string
	require.NoError(t, json.Unmarshal(liveBody, &liveErrPayload))
	require.Equal(t, "too many concurrent route set downloads", liveErrPayload["error"])

	for i := 0; i < cap(srv.routeSetSem); i++ {
		<-srv.routeSetSem
	}

	// Start/Stop server cleanly with live HTTP listener and topology change notification.
	srvLive, err := NewServer(ServerConfig{
		Listen:                       "127.0.0.1:0",
		Store:                        store,
		AdminToken:                   "admin-secret",
		AllowLoopbackRouteSetForTest: true,
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srvLive.Start(ctx)
	}()

	require.Eventually(t, func() bool {
		return srvLive.AdminBoundAddr() != ""
	}, 2*time.Second, 10*time.Millisecond)

	baseURL := "http://" + srvLive.AdminBoundAddr()
	require.Eventually(t, func() bool {
		resp, getErr := http.Get(baseURL + "/api/cp/sync/route-sets/manifest?node_id=gw-1")
		if getErr != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 3*time.Second, 20*time.Millisecond)

	require.NoError(t, srvLive.Close())
	require.NoError(t, <-errCh)
}

func TestRouteSetContent_DomainAndMixedValidation(t *testing.T) {
	// Valid domain route set with # comments, blank lines, wildcards, and CRLF.
	domainSpec := RouteSetSourceSpec{
		Type:         "domain",
		MustMatch:    []string{"cdn.discord.com", "whatsapp.net"},
		MustNotMatch: []string{"example.org"},
	}
	validDomains := []byte("# discord + whatsapp\r\n\r\n*.discord.com # inline comment\r\n.whatsapp.net\r\ntelegram.org\r\n")
	require.NoError(t, validateRouteSetContent(domainSpec, validDomains))

	// Invalid domain route sets rejected.
	require.Error(t, validateRouteSetContent(RouteSetSourceSpec{Type: "domain"}, []byte("# only comments\n\n")))
	require.Error(t, validateRouteSetContent(RouteSetSourceSpec{Type: "domain"}, []byte("not a valid domain!!\n")))
	require.Error(t, validateRouteSetContent(RouteSetSourceSpec{Type: "domain"}, []byte("https://discord.com/app\n")))
	require.Error(t, validateRouteSetContent(RouteSetSourceSpec{Type: "domain"}, []byte("192.0.2.1\n")))

	// Valid mixed route set (CIDRs + IPs + domains, like awg-manager lists).
	mixedSpec := RouteSetSourceSpec{
		Type:         "mixed",
		MustMatch:    []string{"149.154.160.10", "web.telegram.org"},
		MustNotMatch: []string{"1.1.1.1", "google.com"},
	}
	validMixed := []byte("# telegram.txt\n149.154.160.0/20\n91.108.4.1\n*.telegram.org\nt.me\n")
	require.NoError(t, validateRouteSetContent(mixedSpec, validMixed))

	// Invalid mixed route sets rejected.
	require.Error(t, validateRouteSetContent(RouteSetSourceSpec{Type: "mixed"}, []byte("0.0.0.0/0\n")))
	require.Error(t, validateRouteSetContent(RouteSetSourceSpec{Type: "mixed"}, []byte("149.154.160.0/20\ngarbage!!entry\n")))
	require.Error(t, validateRouteSetContent(RouteSetSourceSpec{Type: "mixed"}, []byte("\n# empty\n")))
}

func TestRouteSetMirror_ApplyReplicaStateRejectsOlderThanPersistedRev(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	require.NoError(t, err)

	dir := t.TempDir()
	store := NewStore(t.TempDir())
	mirror, err := NewRouteSetMirror(RouteSetMirrorConfig{
		Store:             store,
		Dir:               dir,
		TrustedPublicKeys: []ed25519.PublicKey{pub},
		MirrorMode:        true,
	})
	require.NoError(t, err)

	mirror.mu.Lock()
	mirror.persistedRev = 5
	mirror.manifestPayload = nil
	mirror.mu.Unlock()

	now := time.Now().UTC()
	stalePayload := RouteSetManifestPayload{
		NetworkID:   "example-mesh",
		ManifestRev: 4,
		GeneratedAt: now,
		ExpiresAt:   now.Add(time.Hour),
		Assets:      []RouteSetManifestAsset{},
	}
	signed, err := SignRouteSetManifest(stalePayload, priv)
	require.NoError(t, err)

	err = mirror.ApplyReplicaState(signed, []ed25519.PublicKey{pub}, "example-mesh", now, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "older than current 5")
}
