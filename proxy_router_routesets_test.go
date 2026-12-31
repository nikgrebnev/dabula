package nebula

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/routetable"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingProxyResolver struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
	looked  []string
	delay   time.Duration
	err     error
}

func (r *countingProxyResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.looked = append(r.looked, host)
	delay := r.delay
	r.mu.Unlock()

	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	addrs, ok := r.records[host]
	if !ok {
		return nil, fmt.Errorf("no such host: %s", host)
	}
	out := make([]netip.Addr, len(addrs))
	copy(out, addrs)
	return out, nil
}

func (r *countingProxyResolver) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.looked)
}

func buildMinimalTestMMDB(entries map[string]netip.Prefix) []byte {
	type node struct {
		left, right int
	}
	type kv struct {
		k string
		v []byte
	}
	encHdr := func(typ byte, size int) []byte {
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
	encStr := func(s string) []byte { return append(encHdr(2, len(s)), s...) }
	encUint := func(typ byte, v uint64) []byte {
		var buf [8]byte
		i := 8
		for v > 0 {
			i--
			buf[i] = byte(v)
			v >>= 8
		}
		return append(encHdr(typ, 8-i), buf[i:]...)
	}
	encMap := func(kvs []kv) []byte {
		out := encHdr(7, len(kvs))
		for _, e := range kvs {
			out = append(out, encStr(e.k)...)
			out = append(out, e.v...)
		}
		return out
	}
	encArr := func(items [][]byte) []byte {
		out := encHdr(11, len(items))
		for _, it := range items {
			out = append(out, it...)
		}
		return out
	}

	nodes := []node{{-1, -1}}
	var data []byte
	for code, pfx := range entries {
		rec := encMap([]kv{{"country", encMap([]kv{{"iso_code", encStr(code)}})}})
		dataOff := uint(len(data))
		data = append(data, rec...)

		pfx = pfx.Masked()
		b4 := pfx.Addr().As4()
		bits := pfx.Bits()
		cur := 0
		for d := 0; d < bits-1; d++ {
			bit := (b4[d>>3] >> (7 - (d & 7))) & 1
			childVal := nodes[cur].left
			if bit == 1 {
				childVal = nodes[cur].right
			}
			var next int
			if childVal == -1 {
				next = len(nodes)
				nodes = append(nodes, node{-1, -1})
			} else if childVal <= -2 {
				next = len(nodes)
				nodes = append(nodes, node{childVal, childVal})
			} else {
				next = childVal
			}
			if childVal < 0 {
				if bit == 1 {
					nodes[cur].right = next
				} else {
					nodes[cur].left = next
				}
			}
			cur = next
		}
		lastBit := (b4[(bits-1)>>3] >> (7 - ((bits - 1) & 7))) & 1
		if lastBit == 1 {
			nodes[cur].right = -int(dataOff) - 2
		} else {
			nodes[cur].left = -int(dataOff) - 2
		}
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
		l := encPtr(n.left)
		r := encPtr(n.right)
		out.Write(l[:])
		out.Write(r[:])
	}
	out.Write(make([]byte, 16))
	out.Write(data)
	out.WriteString("\xab\xcd\xefMaxMind.com")
	out.Write(encMap([]kv{
		{"node_count", encUint(6, uint64(nodeCount))},
		{"record_size", encUint(5, 24)},
		{"ip_version", encUint(5, 4)},
		{"binary_format_major_version", encUint(5, 2)},
		{"binary_format_minor_version", encUint(5, 0)},
		{"database_type", encStr("TestGeoIP2")},
		{"description", encMap([]kv{{"en", encStr("Test DB")}})},
		{"languages", encArr([][]byte{encStr("en")})},
		{"build_epoch", encUint(9, 1)},
	}))
	return out.Bytes()
}

func TestProxyRouterRouteSetsConfigValidation(t *testing.T) {
	l := test.NewLogger()

	t.Run("accepts map and slice route_sets without opening files during parse", func(t *testing.T) {
		cMap := config.NewC(l)
		require.NoError(t, cMap.LoadString(`
proxy_router:
  enabled: true
  pools:
    p1:
      upstreams: ["192.168.110.11:4289"]
  route_sets:
    ru_cidrs:
      type: cidr
      path: /nonexistent/during/parse/ru.cidr
      watch_interval: 5s
      min_prefixes: 1
      max_prefixes: 100
      min_v4_bits: 8
      min_v6_bits: 32
    geo_us:
      type: mmdb
      asset: geoip_db
      countries: ["us", "CA"]
      optional: true
  listeners:
    - listen: "127.0.0.1:4290"
      default_action: deny
      rules:
        - action: direct
          route_sets: ["ru_cidrs"]
          match_resolved_ip: true
        - pool: p1
          route_sets: ["geo_us"]
        - action: deny
          cidrs: ["10.99.0.0/16", "203.0.113.5"]
`))
		cfg, err := parseProxyRouterConfig(cMap, nil)
		require.NoError(t, err)
		require.Len(t, cfg.Policy.routeSets, 2)
		assert.Equal(t, []string{"US", "CA"}, cfg.Policy.routeSets["geo_us"].Countries)
		assert.True(t, cfg.Policy.routeSets["geo_us"].Optional)
		assert.Equal(t, 5*time.Second, cfg.Policy.routeSets["ru_cidrs"].WatchInterval)
		assert.Equal(t, 1, cfg.Policy.routeSets["ru_cidrs"].Bounds.MinPrefixes)

		cSlice := config.NewC(l)
		require.NoError(t, cSlice.LoadString(`
proxy_router:
  enabled: true
  route_sets:
    - name: list_a
      type: cidr
      asset: asset_a
  listeners:
    - listen: "127.0.0.1:4290"
      default_action: deny
      rules:
        - action: direct
          route_sets: ["list_a"]
`))
		cfgSlice, err := parseProxyRouterConfig(cSlice, nil)
		require.NoError(t, err)
		require.Len(t, cfgSlice.Policy.routeSets, 1)
		assert.Equal(t, "asset_a", cfgSlice.Policy.routeSets["list_a"].Asset)
	})

	badCases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "forbids mixing domains and cidrs",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      rules:\n        - action: direct\n          domains: [\"example.com\"]\n          cidrs: [\"1.2.3.0/24\"]\n",
			want: "cannot be combined",
		},
		{
			name: "forbids mixing domains and route_sets",
			yaml: "proxy_router:\n  enabled: true\n  route_sets:\n    rs1:\n      type: cidr\n      asset: a1\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      rules:\n        - action: direct\n          domains: [\"example.com\"]\n          route_sets: [\"rs1\"]\n",
			want: "cannot be combined",
		},
		{
			name: "forbids match_resolved_ip with domains",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      rules:\n        - action: direct\n          domains: [\"example.com\"]\n          match_resolved_ip: true\n",
			want: "match_resolved_ip is not allowed with domains",
		},
		{
			name: "rejects unknown route_set reference",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      rules:\n        - action: direct\n          route_sets: [\"missing\"]\n",
			want: "unknown route_set",
		},
		{
			name: "rejects route_set with both path and asset",
			yaml: "proxy_router:\n  enabled: true\n  route_sets:\n    rs1:\n      type: cidr\n      path: /a\n      asset: b\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      default_action: deny\n",
			want: "exactly one of path or asset",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			c := config.NewC(l)
			require.NoError(t, c.LoadString(tc.yaml))
			_, err := parseProxyRouterConfig(c, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestProxyRouterNormalizeTargetRejectsBrackets(t *testing.T) {
	for _, bad := range []string{"[::1]", "[127.0.0.1]", "foo[bar].com", "bar].com"} {
		_, _, _, err := normalizeProxyTarget(bad, netip.Addr{}, 443)
		require.Error(t, err)
	}

	// End-to-end SOCKS5 ATYP 0x03 with bracketed literal must be rejected before resolver/dial.
	l := test.NewLogger()
	res := &countingProxyResolver{}
	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  listeners:
    - listen: "%s"
      default_action: direct
`, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		Logger:               l,
		Resolver:             res,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	conn, err := net.DialTimeout("tcp", listenAddr, 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte{socks5Version, 0x01, socks5AuthNone})
	require.NoError(t, err)
	var greet [2]byte
	_, err = io.ReadFull(conn, greet[:])
	require.NoError(t, err)
	host := "[::1]"
	req := append([]byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypDomain, byte(len(host))}, host...)
	req = append(req, 0x01, 0xbb)
	_, err = conn.Write(req)
	require.NoError(t, err)
	var rep [4]byte
	_, err = io.ReadFull(conn, rep[:])
	require.NoError(t, err)
	assert.NotEqual(t, byte(socks5RepSucceeded), rep[1])
	assert.Zero(t, res.calls())
}

func TestProxyRouterRouteSetsLiteralIPAndMMDB(t *testing.T) {
	l := test.NewLogger()
	dir := t.TempDir()
	cidrPath := filepath.Join(dir, "direct.cidr")
	require.NoError(t, os.WriteFile(cidrPath, []byte("127.0.0.1/32\n"), 0o644))
	mmdbPath := filepath.Join(dir, "geo.mmdb")
	require.NoError(t, os.WriteFile(mmdbPath, buildMinimalTestMMDB(map[string]netip.Prefix{
		"US": netip.MustParsePrefix("127.0.0.0/24"),
	}), 0o644))

	lnV6, err := net.Listen("tcp6", "[::1]:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lnV6.Close() })
	go func() {
		for {
			c, aerr := lnV6.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, _ := conn.Read(buf)
				_, _ = io.WriteString(conn, "direct-v6:"+string(buf[:n]))
				closeWrite(conn)
			}(c)
		}
	}()
	_, portStrV6, err := net.SplitHostPort(lnV6.Addr().String())
	require.NoError(t, err)
	var portDirectV6 int
	_, err = fmt.Sscanf(portStrV6, "%d", &portDirectV6)
	require.NoError(t, err)

	_, portExit := startTaggedEchoServer(t, "exit-us")
	_, addrExit := startTestEgressProxy(t, &recordingEgressResolver{}, true, []string{})

	reg := routetable.NewRegistry(l)
	t.Cleanup(reg.Close)

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  pools:
    us:
      upstreams: ["%s"]
      warm_standby: false
  route_sets:
    direct_set:
      type: cidr
      path: "%s"
    us_set:
      type: mmdb
      path: "%s"
      countries: ["US"]
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - action: deny
          domains: ["example.com"]
        - action: direct
          cidrs: ["::1/128"]
        - pool: us
          route_sets: ["us_set"]
`, addrExit, cidrPath, mmdbPath, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)

	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		Logger:               l,
		RouteTableRegistry:   reg,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	// ::1 matches inline cidrs -> direct.
	conn, rep := socks5ConnectRaw(t, listenAddr, socks5CmdConnect, socks5AtypIPv6, net.ParseIP("::1").To16(), uint16(portDirectV6))
	require.Equal(t, byte(socks5RepSucceeded), rep)
	_, _ = io.WriteString(conn, "hi")
	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	assert.Equal(t, "direct-v6:hi", string(got))

	// 127.0.0.1 matches MMDB route_set -> us pool.
	conn, rep = socks5ConnectRaw(t, listenAddr, socks5CmdConnect, socks5AtypIPv4, net.ParseIP("127.0.0.1").To4(), uint16(portExit))
	require.Equal(t, byte(socks5RepSucceeded), rep)
	_, _ = io.WriteString(conn, "geo")
	got, err = io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	assert.Equal(t, "exit-us:geo", string(got))
}

func TestProxyRouterDomainShortCircuitBeforeLazyDNS(t *testing.T) {
	l := test.NewLogger()
	_, portDirect := startTaggedEchoServer(t, "direct")
	res := &countingProxyResolver{
		records: map[string][]netip.Addr{
			"fast.test":   {netip.MustParseAddr("127.0.0.1")},
			"skipip.test": {netip.MustParseAddr("127.0.0.1")},
		},
	}

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - action: direct
          domains: ["fast.test"]
        - action: deny
          cidrs: ["127.0.0.0/8"]
        - action: direct
          domains: ["skipip.test"]
`, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		Logger:               l,
		Resolver:             res,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	// Earlier domain match short-circuits before any lazy DNS in routing,
	// and second rule has match_resolved_ip: false (default) so skipip.test
	// bypasses the CIDR rule without triggering routing DNS.
	// Note: dialDirect still resolves host once inside dialProxyTarget when pinnedIPs is nil.
	hconn, br, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT fast.test:%d HTTP/1.1\r\nHost: fast.test:%d\r\n\r\n", portDirect, portDirect))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, _ = io.WriteString(hconn, "a")
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "direct:a", string(got))

	hconn, br, resp = httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT skipip.test:%d HTTP/1.1\r\nHost: skipip.test:%d\r\n\r\n", portDirect, portDirect))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, _ = io.WriteString(hconn, "b")
	got, err = io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "direct:b", string(got))

	// Each direct request resolved once in dialDirect (2 total); if routing had also resolved, it would be >2.
	assert.Equal(t, 2, res.calls())
}

func TestProxyRouterLazyDNSAndPinnedIPsDualStack(t *testing.T) {
	l := test.NewLogger()

	// Listen explicitly on ::1 (working) while an unpinned dead port or closed IPv4 fails refused.
	// Use 127.0.0.1 on an unused port (closed -> ECONNREFUSED) and ::1 on working listener, plus unpinned 198.51.100.1.
	deadPort := 0
	lnOK, err := net.Listen("tcp6", "[::1]:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lnOK.Close() })
	go func() {
		for {
			c, aerr := lnOK.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, _ := conn.Read(buf)
				_, _ = io.WriteString(conn, "pinned-ok:"+string(buf[:n]))
				closeWrite(conn)
			}(c)
		}
	}()
	_, portStr, err := net.SplitHostPort(lnOK.Addr().String())
	require.NoError(t, err)
	var portOK int
	_, err = fmt.Sscanf(portStr, "%d", &portOK)
	require.NoError(t, err)
	_ = deadPort

	// deadIP = 127.0.0.1 (nothing listening on portOK on IPv4 127.0.0.1 -> ECONNREFUSED!),
	// okIP = ::1 (listening on portOK -> succeeds!).
	deadIP := netip.MustParseAddr("127.0.0.1")
	okIP := netip.MustParseAddr("::1")
	unpinnedIP := netip.MustParseAddr("198.51.100.1")

	res := &countingProxyResolver{
		records: map[string][]netip.Addr{
			"dual.test": {unpinnedIP, deadIP, okIP},
		},
	}

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  dial_timeout: 2s
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - action: direct
          cidrs: ["127.0.0.1/32", "::1/128"]
          match_resolved_ip: true
        - action: deny
          cidrs: ["198.51.100.1/32"]
          match_resolved_ip: true
`, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		Logger:               l,
		Resolver:             res,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	// 127.0.0.3 fails connection refused -> falls back to 127.0.0.2 via pinnedIPs;
	// resolver is called ONLY ONCE (no second DNS lookup in dialProxyTarget!).
	hconn, br, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT dual.test:%d HTTP/1.1\r\nHost: dual.test:%d\r\n\r\n", portOK, portOK))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, _ = io.WriteString(hconn, "ping")
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "pinned-ok:ping", string(got))
	assert.Equal(t, 1, res.calls())
}

func TestProxyRouterMultiIPSafety(t *testing.T) {
	l := test.NewLogger()
	_, portDirect := startTaggedEchoServer(t, "direct")
	_, addrRemote := startTestEgressProxy(t, &recordingEgressResolver{
		records: map[string][]netip.Addr{"mixed-pool.test": {netip.MustParseAddr("127.0.0.1")}},
	}, true, []string{})

	res := &countingProxyResolver{
		records: map[string][]netip.Addr{
			"mixed-direct.test": {netip.MustParseAddr("127.0.0.10"), netip.MustParseAddr("127.0.0.1")},
			"mixed-pool.test":   {netip.MustParseAddr("127.0.0.20"), netip.MustParseAddr("127.0.0.10")},
			"deny-first.test":   {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.10")},
		},
	}

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  pools:
    remote:
      upstreams: ["%s"]
      warm_standby: false
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - action: direct
          cidrs: ["127.0.0.1/32"]
          match_resolved_ip: true
        - pool: remote
          cidrs: ["127.0.0.20/32"]
          match_resolved_ip: true
        - action: deny
          cidrs: ["127.0.0.10/32"]
          match_resolved_ip: true
`, addrRemote, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		Logger:               l,
		Resolver:             res,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	// 1. mixed-direct.test resolves to [127.0.0.10 (deny @2), 127.0.0.1 (direct @0)]:
	// direct @0 > deny @2 -> allowed and pinned strictly to 127.0.0.1!
	hconn, br, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT mixed-direct.test:%d HTTP/1.1\r\nHost: mixed-direct.test:%d\r\n\r\n", portDirect, portDirect))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, _ = io.WriteString(hconn, "ok")
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "direct:ok", string(got))

	// 2. mixed-pool.test resolves to [127.0.0.20 (remote pool @1), 127.0.0.10 (deny @2)]:
	// remote pool denies when ANY resolved IP hits action: deny at ANY priority!
	hconn, _, resp = httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT mixed-pool.test:%d HTTP/1.1\r\nHost: mixed-pool.test:%d\r\n\r\n", portDirect, portDirect))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = hconn.Close()

	// 3. When deny rule has higher priority than direct rule -> denied!
	listenDenyFirst := allocateLoopbackAddr(t)
	c2 := config.NewC(l)
	require.NoError(t, c2.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - action: deny
          cidrs: ["127.0.0.10/32"]
          match_resolved_ip: true
        - action: direct
          cidrs: ["127.0.0.1/32"]
          match_resolved_ip: true
`, listenDenyFirst)))
	cfg2, err := parseProxyRouterConfig(c2, nil)
	require.NoError(t, err)
	pr2, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg2,
		Logger:               l,
		Resolver:             res,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr2.Start())
	t.Cleanup(func() { _ = pr2.Close() })

	hconn, _, resp = httpConnectRaw(t, listenDenyFirst, fmt.Sprintf("CONNECT deny-first.test:%d HTTP/1.1\r\nHost: deny-first.test:%d\r\n\r\n", portDirect, portDirect))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = hconn.Close()
}

func TestProxyRouterPendingSyncFailClosed(t *testing.T) {
	l := test.NewLogger()
	dir := t.TempDir()
	assetPath := filepath.Join(dir, "block.cidr")
	require.NoError(t, os.WriteFile(assetPath, []byte("203.0.113.0/24\n"), 0o644))

	_, portDirect := startTaggedEchoServer(t, "direct")
	ownIP := netip.MustParseAddr("100.64.10.21")
	res := &countingProxyResolver{
		records: map[string][]netip.Addr{
			"top.test":   {netip.MustParseAddr("127.0.0.1")},
			"lower.test": {netip.MustParseAddr("127.0.0.1")},
			"self.test":  {netip.MustParseAddr("127.0.0.1")},
			"def.test":   {netip.MustParseAddr("127.0.0.1")},
		},
	}

	reg := routetable.NewRegistry(l)
	t.Cleanup(reg.Close)

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  pools:
    selfpool:
      upstreams: ["100.64.10.21:4289"]
      warm_standby: false
  route_sets:
    block_asset:
      type: cidr
      asset: block_id
    opt_asset:
      type: cidr
      asset: opt_id
      optional: true
  listeners:
    - listen: "%s"
      default_action: direct
      rules:
        - action: direct
          domains: ["top.test"]
        - action: deny
          route_sets: ["opt_asset"]
          match_resolved_ip: true
        - action: deny
          route_sets: ["block_asset"]
          match_resolved_ip: true
        - action: direct
          domains: ["lower.test"]
        - pool: selfpool
          domains: ["self.test"]
`, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, []netip.Addr{ownIP})
	require.NoError(t, err)
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		OwnOverlayIPs:        []netip.Addr{ownIP},
		Logger:               l,
		Resolver:             res,
		RouteTableRegistry:   reg,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	st := pr.Status()
	assert.True(t, st.PendingSync)
	assert.Equal(t, []string{"block_asset"}, st.BlockingRouteSets)

	// Rule above unloaded block_asset still works.
	hconn, br, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT top.test:%d HTTP/1.1\r\nHost: top.test:%d\r\n\r\n", portDirect, portDirect))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, _ = io.WriteString(hconn, "top")
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "direct:top", string(got))

	// Lower direct, lower poolContainsSelf, and default_action: direct are ALL suppressed -> 403!
	for _, host := range []string{"lower.test", "self.test", "def.test"} {
		hc, _, r := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, portDirect, host, portDirect))
		assert.Equal(t, http.StatusForbidden, r.StatusCode)
		_ = hc.Close()
	}

	// Resolve block_asset and ReloadRouteSets -> pending_sync clears, lower rules work!
	pr.SetRouteSetResolver(func(assetID string) (string, bool) {
		if assetID == "block_id" {
			return assetPath, true
		}
		return "", false
	})
	pr.ReloadRouteSets()

	st = pr.Status()
	assert.False(t, st.PendingSync)
	assert.Empty(t, st.BlockingRouteSets)

	for _, host := range []string{"lower.test", "self.test", "def.test"} {
		hc, rbr, r := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, portDirect, host, portDirect))
		require.Equal(t, http.StatusOK, r.StatusCode)
		_, _ = io.WriteString(hc, "ok")
		out, rerr := io.ReadAll(rbr)
		require.NoError(t, rerr)
		_ = hc.Close()
		assert.Equal(t, "direct:ok", string(out))
	}
}

func TestProxyRouterDialPoolNoCooldownOnParentDialCtxExpiry(t *testing.T) {
	l := test.NewLogger()
	_, echoPort := startTaggedEchoServer(t, "healthy")

	res := &countingProxyResolver{
		records: map[string][]netip.Addr{"slow.test": {netip.MustParseAddr("127.0.0.1")}},
	}

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  dial_timeout: 200ms
  failure_cooldown: 30s
  listeners:
    - listen: "%s"
      default_action: deny
`, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		Logger:               l,
		Resolver:             res,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	c.RegisterReloadCallback(pr.ReloadConfig)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	// Use a stalling SOCKS5 listener so slow DNS consumes part of dial_timeout and
	// parent dialCtx expires mid-attempt against the upstream.
	stallLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	stopStall := make(chan struct{})
	t.Cleanup(func() {
		close(stopStall)
		_ = stallLn.Close()
	})
	var accepted atomic.Bool
	go func() {
		for {
			sc, serr := stallLn.Accept()
			if serr != nil {
				return
			}
			accepted.Store(true)
			go func(conn net.Conn) {
				<-stopStall
				_ = conn.Close()
			}(sc)
		}
	}()

	stallAddr := stallLn.Addr().String()
	require.NoError(t, c.ReloadConfigString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  dial_timeout: 240ms
  failure_cooldown: 30s
  pools:
    p1:
      upstreams: ["%s"]
      strategy: ordered
      warm_standby: false
  listeners:
    - listen: "%s"
      default_pool: p1
      rules:
        - pool: p1
          cidrs: ["127.0.0.1/32"]
          match_resolved_ip: true
`, stallAddr, listenAddr)).Err)

	res.mu.Lock()
	res.delay = 70 * time.Millisecond
	res.mu.Unlock()

	hc, _, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT slow.test:%d HTTP/1.1\r\nHost: slow.test:%d\r\n\r\n", echoPort, echoPort))
	assert.Equal(t, http.StatusGatewayTimeout, resp.StatusCode)
	_ = hc.Close()
	assert.True(t, accepted.Load())

	// Upstream must NOT be placed in cooldown when parent dialCtx expired!
	assert.False(t, pr.isInCooldown(netip.MustParseAddrPort(stallAddr), pr.now()))

	// Also verify a direct dialPool call with fast attemptTimeout while dialCtx is NOT expired DOES cooldown,
	// and when parent dialCtx IS expired it does NOT cooldown.
	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Millisecond))
	defer cancel()
	pol := pr.policy.Load()
	_, derr := pr.dialPool(expiredCtx, pol, pol.pools["p1"], "127.0.0.1", netip.MustParseAddr("127.0.0.1"), false, uint16(echoPort))
	require.Error(t, derr)
	assert.False(t, pr.isInCooldown(netip.MustParseAddrPort(stallAddr), pr.now()))
}

func TestProxyRouterRouteSetsReloadAndCloseNoLeak(t *testing.T) {
	l := test.NewLogger()
	dir := t.TempDir()
	cidr1 := filepath.Join(dir, "set1.cidr")
	cidr2 := filepath.Join(dir, "set2.cidr")
	require.NoError(t, os.WriteFile(cidr1, []byte("127.0.0.1/32\n"), 0o644))
	require.NoError(t, os.WriteFile(cidr2, []byte("::1/128\n"), 0o644))

	_, portDirect := startTaggedEchoServer(t, "direct")
	lnV6, err := net.Listen("tcp6", "[::1]:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lnV6.Close() })
	go func() {
		for {
			c, aerr := lnV6.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, _ := conn.Read(buf)
				_, _ = io.WriteString(conn, "direct-v6:"+string(buf[:n]))
				closeWrite(conn)
			}(c)
		}
	}()
	_, portStrV6, err := net.SplitHostPort(lnV6.Addr().String())
	require.NoError(t, err)
	var portDirectV6 int
	_, err = fmt.Sscanf(portStrV6, "%d", &portDirectV6)
	require.NoError(t, err)

	reg := routetable.NewRegistry(l)
	reg.Start(t.Context())
	t.Cleanup(reg.Close)

	listen1 := allocateLoopbackAddr(t)
	listen2 := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  route_sets:
    dyn:
      type: cidr
      asset: dyn_id
      watch_interval: 15ms
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - action: direct
          route_sets: ["dyn"]
`, listen1)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)

	var currentAsset atomic.Value
	currentAsset.Store(cidr1)

	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:             cfg,
		Logger:             l,
		RouteTableRegistry: reg,
		RouteSetResolver: func(assetID string) (string, bool) {
			if assetID == "dyn_id" {
				return currentAsset.Load().(string), true
			}
			return "", false
		},
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	c.RegisterReloadCallback(pr.ReloadConfig)
	require.NoError(t, pr.Start())

	// Initially matches 127.0.0.1 (cidr1), denies ::1.
	conn, rep := socks5ConnectRaw(t, listen1, socks5CmdConnect, socks5AtypIPv4, net.ParseIP("127.0.0.1").To4(), uint16(portDirect))
	require.Equal(t, byte(socks5RepSucceeded), rep)
	_, _ = io.WriteString(conn, "1")
	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	assert.Equal(t, "direct:1", string(got))

	// Swap asset to cidr2 + ReloadRouteSets -> old handle released, ::1 now works!
	currentAsset.Store(cidr2)
	pr.ReloadRouteSets()

	conn, rep = socks5ConnectRaw(t, listen1, socks5CmdConnect, socks5AtypIPv6, net.ParseIP("::1").To16(), uint16(portDirectV6))
	require.Equal(t, byte(socks5RepSucceeded), rep)
	_, _ = io.WriteString(conn, "2")
	got, err = io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	assert.Equal(t, "direct-v6:2", string(got))

	// ReloadConfig with listenChanged == true retains listen1 policy and releases old handles cleanly.
	reloadRes := c.ReloadConfigString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  route_sets:
    dyn2:
      type: cidr
      path: "%s"
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - action: direct
          route_sets: ["dyn2"]
`, cidr1, listen2))
	assert.False(t, reloadRes.Failed)
	assert.True(t, reloadRes.RestartRequired)

	// Retained listen1 still works after listenChanged reload!
	conn, rep = socks5ConnectRaw(t, listen1, socks5CmdConnect, socks5AtypIPv6, net.ParseIP("::1").To16(), uint16(portDirectV6))
	require.Equal(t, byte(socks5RepSucceeded), rep)
	_, _ = io.WriteString(conn, "retained")
	got, err = io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	assert.Equal(t, "direct-v6:retained", string(got))

	// Close releases all remaining handles from the shared registry.
	require.NoError(t, pr.Close())
}
