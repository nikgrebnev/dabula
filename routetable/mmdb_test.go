package routetable

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mmdbTrieNode struct {
	left  int // >= 0: child node index; -1: empty; <= -2: -(dataOff + 2)
	right int
}

type testMMDBBuilder struct {
	ipVersion uint16
	nodes     []mmdbTrieNode
	data      []byte
}

func newTestMMDBBuilder(ipVersion uint16) *testMMDBBuilder {
	return &testMMDBBuilder{
		ipVersion: ipVersion,
		nodes:     []mmdbTrieNode{{-1, -1}},
	}
}

func (b *testMMDBBuilder) addData(rec []byte) uint {
	off := uint(len(b.data))
	b.data = append(b.data, rec...)
	return off
}

func (b *testMMDBBuilder) insertPrefix(pfx netip.Prefix, dataOff uint) {
	pfx = pfx.Masked()
	var addrBytes [16]byte
	var bits int
	if b.ipVersion == 4 {
		b4 := pfx.Addr().As4()
		copy(addrBytes[:4], b4[:])
		bits = pfx.Bits()
	} else if pfx.Addr().Is4() {
		b4 := pfx.Addr().As4()
		copy(addrBytes[12:16], b4[:])
		bits = pfx.Bits() + 96
	} else {
		addrBytes = pfx.Addr().As16()
		bits = pfx.Bits()
	}

	cur := 0
	for d := 0; d < bits-1; d++ {
		bit := (addrBytes[d>>3] >> (7 - (d & 7))) & 1
		var childVal int
		if bit == 1 {
			childVal = b.nodes[cur].right
		} else {
			childVal = b.nodes[cur].left
		}
		var next int
		if childVal == -1 {
			next = len(b.nodes)
			b.nodes = append(b.nodes, mmdbTrieNode{-1, -1})
		} else if childVal <= -2 {
			next = len(b.nodes)
			b.nodes = append(b.nodes, mmdbTrieNode{childVal, childVal})
		} else {
			next = childVal
		}
		if childVal < 0 {
			if bit == 1 {
				b.nodes[cur].right = next
			} else {
				b.nodes[cur].left = next
			}
		}
		cur = next
	}

	lastBit := (addrBytes[(bits-1)>>3] >> (7 - ((bits - 1) & 7))) & 1
	if lastBit == 1 {
		b.nodes[cur].right = -int(dataOff) - 2
	} else {
		b.nodes[cur].left = -int(dataOff) - 2
	}
}

func (b *testMMDBBuilder) build() []byte {
	nodeCount := uint32(len(b.nodes))
	encodePtr := func(v int) [3]byte {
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
	for _, n := range b.nodes {
		l := encodePtr(n.left)
		r := encodePtr(n.right)
		out.Write(l[:])
		out.Write(r[:])
	}
	out.Write(make([]byte, 16))
	out.Write(b.data)
	out.WriteString("\xab\xcd\xefMaxMind.com")
	out.Write(mmdbEncodeMap([]mmdbKV{
		{"node_count", mmdbEncodeUint(6, uint64(nodeCount))},
		{"record_size", mmdbEncodeUint(5, 24)},
		{"ip_version", mmdbEncodeUint(5, uint64(b.ipVersion))},
		{"binary_format_major_version", mmdbEncodeUint(5, 2)},
		{"binary_format_minor_version", mmdbEncodeUint(5, 0)},
		{"database_type", mmdbEncodeString("TestGeoIP2")},
		{"description", mmdbEncodeMap([]mmdbKV{{"en", mmdbEncodeString("Test DB")}})},
		{"languages", mmdbEncodeArray([][]byte{mmdbEncodeString("en")})},
		{"build_epoch", mmdbEncodeUint(9, 1)},
	}))
	return out.Bytes()
}

type mmdbKV struct {
	k string
	v []byte
}

func mmdbEncodeHeader(typ byte, size int) []byte {
	var ctrl byte
	var extra []byte
	switch {
	case size < 29:
		ctrl = byte(size)
	case size < 285:
		ctrl = 29
		extra = []byte{byte(size - 29)}
	case size < 65821:
		ctrl = 30
		s := size - 285
		extra = []byte{byte(s >> 8), byte(s)}
	default:
		ctrl = 31
		s := size - 65821
		extra = []byte{byte(s >> 16), byte(s >> 8), byte(s)}
	}
	if typ < 8 {
		return append([]byte{(typ << 5) | ctrl}, extra...)
	}
	return append([]byte{ctrl, typ - 7}, extra...)
}

func mmdbEncodeString(s string) []byte {
	return append(mmdbEncodeHeader(2, len(s)), s...)
}

func mmdbEncodeUint(typ byte, v uint64) []byte {
	var buf [8]byte
	i := 8
	for v > 0 {
		i--
		buf[i] = byte(v)
		v >>= 8
	}
	return append(mmdbEncodeHeader(typ, 8-i), buf[i:]...)
}

func mmdbEncodeMap(entries []mmdbKV) []byte {
	out := mmdbEncodeHeader(7, len(entries))
	for _, e := range entries {
		out = append(out, mmdbEncodeString(e.k)...)
		out = append(out, e.v...)
	}
	return out
}

func mmdbEncodeArray(items [][]byte) []byte {
	out := mmdbEncodeHeader(11, len(items))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func mmdbCountryRecord(code string) []byte {
	return mmdbEncodeMap([]mmdbKV{
		{"country", mmdbEncodeMap([]mmdbKV{{"iso_code", mmdbEncodeString(code)}})},
	})
}

func mmdbRegisteredCountryRecord(code string) []byte {
	return mmdbEncodeMap([]mmdbKV{
		{"registered_country", mmdbEncodeMap([]mmdbKV{{"iso_code", mmdbEncodeString(code)}})},
	})
}

func TestMMDB_SchemasHintFlipAndOffsetZero(t *testing.T) {
	b := newTestMMDBBuilder(6)
	// Put "RU" as top-level string at offset 0 (verifies offset == 0 is valid match!).
	off0 := b.addData(mmdbEncodeString("ru"))
	require.Equal(t, uint(0), off0)

	offStruct := b.addData(mmdbCountryRecord("DE"))
	offReg := b.addData(mmdbRegisteredCountryRecord("fr"))
	offStr2 := b.addData(mmdbEncodeString("JP"))
	offEmpty := b.addData(mmdbEncodeMap([]mmdbKV{{"traits", mmdbEncodeMap(nil)}}))

	b.insertPrefix(netip.MustParsePrefix("1.2.3.0/24"), off0)
	b.insertPrefix(netip.MustParsePrefix("5.6.7.0/24"), offStruct)
	b.insertPrefix(netip.MustParsePrefix("8.8.8.0/24"), offReg)
	b.insertPrefix(netip.MustParsePrefix("2001:db8:1::/48"), offStr2)
	b.insertPrefix(netip.MustParsePrefix("2001:db8:2::/48"), offEmpty)

	r, err := OpenMMDBBytes(b.build(), MMDBOptions{Verify: true})
	require.NoError(t, err)

	m, err := NewMMDBActionMatcher(r, map[string]uint16{
		" ru ": 10,
		"de":   20,
		"FR":   30,
		"jp":   40,
	})
	require.NoError(t, err)

	tests := []struct {
		ip   string
		act  uint16
		want bool
	}{
		{"1.2.3.4", 10, true},
		{"::ffff:1.2.3.4", 10, true},
		{"5.6.7.8", 20, true},
		{"8.8.8.8", 30, true},
		{"2001:db8:1::42", 40, true},
		{"2001:db8:2::1", 0, false},
		{"9.9.9.9", 0, false},
	}
	for _, tc := range tests {
		addr := netip.MustParseAddr(tc.ip)
		act, ok := m.Lookup(addr)
		assert.Equal(t, tc.want, ok, tc.ip)
		assert.Equal(t, tc.act, act, tc.ip)
		assert.Equal(t, tc.want, m.Contains(addr), tc.ip)
	}

	// Zone ID stripping on Lookup
	act, ok := m.Lookup(netip.MustParseAddr("2001:db8:1::42%eth0"))
	assert.True(t, ok)
	assert.Equal(t, uint16(40), act)

	act, ok = m.Lookup(netip.MustParseAddr("::ffff:1.2.3.4%en0"))
	assert.True(t, ok)
	assert.Equal(t, uint16(10), act)

	// ExtractCIDRs matches exact same normalized prefixes
	cidrs, err := r.ExtractCIDRs([]string{"RU", "de", "fr", "jp"})
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("1.2.3.0/24"),
		netip.MustParsePrefix("5.6.7.0/24"),
		netip.MustParsePrefix("8.8.8.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
	}, cidrs)
}

func TestMMDB_IPv4OnlyDBAndZeroAllocs(t *testing.T) {
	b := newTestMMDBBuilder(4)
	offRU := b.addData(mmdbCountryRecord("RU"))
	b.insertPrefix(netip.MustParsePrefix("10.20.0.0/16"), offRU)

	r, err := OpenMMDBBytes(b.build(), MMDBOptions{Verify: true})
	require.NoError(t, err)
	m, err := NewMMDBMatcher(r, []string{"RU"})
	require.NoError(t, err)

	assert.True(t, m.Contains(netip.MustParseAddr("10.20.1.2")))
	assert.True(t, m.Contains(netip.MustParseAddr("::ffff:10.20.1.2")))
	assert.False(t, m.Contains(netip.MustParseAddr("2001:db8::1")))
	assert.False(t, m.Contains(netip.MustParseAddr("11.0.0.1")))
	assert.False(t, m.Contains(netip.Addr{}))

	v4Hit := netip.MustParseAddr("10.20.1.2")
	v4Miss := netip.MustParseAddr("11.0.0.1")
	v6OnV4 := netip.MustParseAddr("2001:db8::1")
	v4Mapped := netip.MustParseAddr("::ffff:10.20.1.2")

	for _, addr := range []netip.Addr{v4Hit, v4Miss, v6OnV4, v4Mapped} {
		allocs := testing.AllocsPerRun(100, func() {
			_, _ = m.Lookup(addr)
		})
		assert.Zerof(t, allocs, "Lookup(%s) must allocate 0 bytes", addr)
	}
}

func TestMMDB_DisableIPv4Probe(t *testing.T) {
	for _, pfxStr := range []string{"::/64", "::/1"} {
		t.Run(pfxStr, func(t *testing.T) {
			b := newTestMMDBBuilder(6)
			offRU := b.addData(mmdbCountryRecord("RU"))
			b.insertPrefix(netip.MustParsePrefix(pfxStr), offRU)
			b.insertPrefix(netip.MustParsePrefix("2001:db8::/32"), offRU)

			r, err := OpenMMDBBytes(b.build(), MMDBOptions{Verify: true})
			require.NoError(t, err)
			assert.True(t, r.disableIPv4)

			m, err := NewMMDBMatcher(r, []string{"RU"})
			require.NoError(t, err)

			// IPv4 & IPv4-mapped must not be hijacked by ::/64 or ::/1
			assert.False(t, m.Contains(netip.MustParseAddr("1.2.3.4")))
			assert.False(t, m.Contains(netip.MustParseAddr("::ffff:1.2.3.4")))
			// ::/96 alias must be ignored
			assert.False(t, m.Contains(netip.MustParseAddr("::1")))
			// Non-alias inside ::/64 or ::/1 still matches
			assert.True(t, m.Contains(netip.MustParseAddr("2001:db8::1")))
			if pfxStr == "::/64" {
				assert.True(t, m.Contains(netip.MustParseAddr("::1:0:0:1")))
			} else {
				assert.True(t, m.Contains(netip.MustParseAddr("4000::1")))
			}

			// Verify ExtractCIDRs parity with Lookup when ::/96 is stripped from ::/64 or ::/1
			cidrs, err := r.ExtractCIDRs([]string{"RU"})
			require.NoError(t, err)
			cmLite := new(bart.Lite)
			for _, p := range cidrs {
				cmLite.Insert(p)
			}
			cm := &CIDRMatcher{lite: cmLite.AggregatePersist()}
			for _, s := range []string{"1.2.3.4", "::ffff:1.2.3.4", "::1", "::1:0:0:1", "2001:db8::1", "4000::1"} {
				addr := netip.MustParseAddr(s)
				assert.Equalf(t, cm.Contains(addr), m.Contains(addr), "parity mismatch for %s", s)
			}
		})
	}
}

func TestMMDB_AliasGuardsAndExtractParity(t *testing.T) {
	b := newTestMMDBBuilder(6)
	offRU := b.addData(mmdbCountryRecord("RU"))

	// Real v4 + real v6 + NAT64 64:ff9b::/96 (not an alias)
	b.insertPrefix(netip.MustParsePrefix("45.10.0.0/16"), offRU)
	b.insertPrefix(netip.MustParsePrefix("2a00:1450::/32"), offRU)
	b.insertPrefix(netip.MustParsePrefix("64:ff9b::/96"), offRU)

	// Explicit records inside alias ranges (::/96 is tested via ::/64 in TestMMDB_DisableIPv4Probe)
	b.insertPrefix(netip.MustParsePrefix("::ffff:192.0.2.0/120"), offRU)
	b.insertPrefix(netip.MustParsePrefix("::ffff:0:192.0.2.0/120"), offRU)
	b.insertPrefix(netip.MustParsePrefix("2002:0102:0300::/40"), offRU)
	b.insertPrefix(netip.MustParsePrefix("2001:0000:4136::/48"), offRU)

	r, err := OpenMMDBBytes(b.build(), MMDBOptions{Verify: true})
	require.NoError(t, err)
	assert.False(t, r.disableIPv4)

	m, err := NewMMDBMatcher(r, []string{"RU"})
	require.NoError(t, err)

	cidrs, err := r.ExtractCIDRs([]string{"RU"})
	require.NoError(t, err)

	// Build a CIDRMatcher from extracted prefixes to check 1:1 parity
	cmLite := new(bart.Lite)
	for _, p := range cidrs {
		cmLite.Insert(p)
	}
	cm := &CIDRMatcher{lite: cmLite.AggregatePersist()}

	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("45.10.0.0/16"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("2a00:1450::/32"),
	}, cidrs)

	probeAddrs := []string{
		"45.10.1.1",
		"::ffff:45.10.1.1",
		"2a00:1450::1",
		"64:ff9b::1.2.3.4",
		"192.0.2.1",
		"::ffff:192.0.2.1",
		"::ffff:0:192.0.2.1",
		"2002:0102:0304::1",
		"2001:0000:4136::1",
		"::1",
	}
	for _, s := range probeAddrs {
		addr := netip.MustParseAddr(s)
		assert.Equalf(t, cm.Contains(addr), m.Contains(addr), "parity mismatch for %s", s)
	}
}

func TestMMDB_DefaultAndPrePunchedRejection(t *testing.T) {
	t.Run("split default v4", func(t *testing.T) {
		b := newTestMMDBBuilder(4)
		off := b.addData(mmdbCountryRecord("RU"))
		b.insertPrefix(netip.MustParsePrefix("0.0.0.0/1"), off)
		b.insertPrefix(netip.MustParsePrefix("128.0.0.0/1"), off)

		r, err := OpenMMDBBytes(b.build(), MMDBOptions{Verify: true})
		require.NoError(t, err)

		_, err = NewMMDBMatcher(r, []string{"RU"})
		require.Error(t, err)
		_, err = r.ExtractCIDRs([]string{"RU"})
		require.Error(t, err)
	})

	t.Run("split default v6", func(t *testing.T) {
		b := newTestMMDBBuilder(6)
		off := b.addData(mmdbCountryRecord("RU"))
		b.insertPrefix(netip.MustParsePrefix("::/1"), off)
		b.insertPrefix(netip.MustParsePrefix("8000::/1"), off)

		r, err := OpenMMDBBytes(b.build(), MMDBOptions{Verify: true})
		require.NoError(t, err)

		_, err = NewMMDBMatcher(r, []string{"RU"})
		require.Error(t, err)
		_, err = r.ExtractCIDRs([]string{"RU"})
		require.Error(t, err)
	})

	t.Run("pre-punched default v6 minus aliases", func(t *testing.T) {
		b := newTestMMDBBuilder(6)
		off := b.addData(mmdbCountryRecord("RU"))

		all := new(bart.Lite)
		all.Insert(allV6)
		prePunched := all.DifferencePersist(aliasLite).AggregatePersist()
		for p := range prePunched.AllSorted() {
			b.insertPrefix(p, off)
		}

		r, err := OpenMMDBBytes(b.build(), MMDBOptions{Verify: true})
		require.NoError(t, err)

		_, err = NewMMDBMatcher(r, []string{"RU"})
		require.Error(t, err)
		_, err = r.ExtractCIDRs([]string{"RU"})
		require.Error(t, err)
	})
}

func TestMMDB_FallbackMapHighOffset(t *testing.T) {
	b := newTestMMDBBuilder(4)
	// Pad data section with >= 1<<19 bytes via a valid US record referenced in tree.
	padOff := b.addData(mmdbEncodeString(strings.Repeat("X", 1<<19)))
	ruOff := b.addData(mmdbEncodeString("RU"))
	require.GreaterOrEqual(t, ruOff, uint(1<<19))

	b.insertPrefix(netip.MustParsePrefix("192.0.2.0/24"), padOff)
	b.insertPrefix(netip.MustParsePrefix("198.51.100.0/24"), ruOff)

	r, err := OpenMMDBBytes(b.build(), MMDBOptions{Verify: true})
	require.NoError(t, err)

	m, err := NewMMDBActionMatcher(r, map[string]uint16{"RU": 7})
	require.NoError(t, err)
	assert.Nil(t, m.dense)
	assert.NotNil(t, m.fallback)

	act, ok := m.Lookup(netip.MustParseAddr("198.51.100.42"))
	assert.True(t, ok)
	assert.Equal(t, uint16(7), act)
	assert.False(t, m.Contains(netip.MustParseAddr("192.0.2.1")))

	hit := netip.MustParseAddr("198.51.100.42")
	allocs := testing.AllocsPerRun(100, func() {
		_, _ = m.Lookup(hit)
	})
	assert.Zero(t, allocs)
}

func TestMMDB_OpenFileErrorsAndValidation(t *testing.T) {
	b := newTestMMDBBuilder(4)
	off := b.addData(mmdbCountryRecord("RU"))
	b.insertPrefix(netip.MustParsePrefix("10.0.0.0/8"), off)
	raw := b.build()

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "test.mmdb")
	require.NoError(t, os.WriteFile(path, raw, 0644))

	r, err := OpenMMDB(path, MMDBOptions{Verify: true})
	require.NoError(t, err)
	m, err := NewMMDBMatcher(r, []string{"RU"})
	require.NoError(t, err)
	assert.True(t, m.Contains(netip.MustParseAddr("10.1.2.3")))

	// MaxBytes rejection
	_, err = OpenMMDB(path, MMDBOptions{MaxBytes: int64(len(raw) - 1)})
	require.Error(t, err)
	_, err = OpenMMDBBytes(raw, MMDBOptions{MaxBytes: int64(len(raw) - 1)})
	require.Error(t, err)

	// MaxNetworks rejection
	rMaxNet, err := OpenMMDBBytes(raw, MMDBOptions{MaxNetworks: 0}) // defaults to 5M -> succeeds
	require.NoError(t, err)
	rMaxNet.maxNetworks = 0
	_, err = NewMMDBMatcher(rMaxNet, []string{"RU"})
	require.Error(t, err)

	// Corrupt / truncated MMDB rejection
	_, err = OpenMMDBBytes(raw[:len(raw)/2], MMDBOptions{})
	require.Error(t, err)
	corrupt := append([]byte(nil), raw...)
	// Corrupt first node pointer beyond data section
	corrupt[0], corrupt[1], corrupt[2] = 0x7f, 0xff, 0xff
	_, err = OpenMMDBBytes(corrupt, MMDBOptions{Verify: true})
	require.Error(t, err)

	// Non-regular FIFO rejection
	if runtime.GOOS != "windows" {
		fifoPath := filepath.Join(tmpDir, "test.fifo")
		if err := syscall.Mkfifo(fifoPath, 0600); err == nil {
			_, err = OpenMMDB(fifoPath, MMDBOptions{})
			require.Error(t, err)
		}
	}

	// Argument validation errors
	_, err = NewMMDBActionMatcher(nil, map[string]uint16{"RU": 1})
	require.Error(t, err)
	_, err = NewMMDBActionMatcher(r, nil)
	require.Error(t, err)
	_, err = NewMMDBActionMatcher(r, map[string]uint16{"  ": 1})
	require.Error(t, err)
	_, err = NewMMDBActionMatcher(r, map[string]uint16{"RU": 0})
	require.Error(t, err)
	_, err = NewMMDBActionMatcher(r, map[string]uint16{"ru": 1, "RU": 2})
	require.Error(t, err)
	_, err = NewMMDBMatcher(r, nil)
	require.Error(t, err)
	_, err = NewMMDBMatcher(r, []string{""})
	require.Error(t, err)
	_, err = r.ExtractCIDRs(nil)
	require.Error(t, err)
	_, err = (*MMDBReader)(nil).ExtractCIDRs([]string{"RU"})
	require.Error(t, err)
}
