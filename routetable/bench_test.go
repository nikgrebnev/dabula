package routetable

import (
	"bytes"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func BenchmarkCIDRLookup(b *testing.B) {
	var buf []byte
	for i := 0; i < 10000; i++ {
		pfx := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i / 256), byte(i % 256), 0}), 24)
		buf = append(buf, []byte(pfx.String()+"\n")...)
	}
	buf = append(buf, []byte("2001:db8::/32\n")...)

	matcher, err := ParseCIDR(bytes.NewReader(buf), 200000, CIDRBounds{})
	require.NoError(b, err)

	ipV4Hit := netip.MustParseAddr("10.0.5.1")
	ipV4Miss := netip.MustParseAddr("192.168.1.1")
	ipV6Hit := netip.MustParseAddr("2001:db8::1234")
	ipV4Mapped := netip.MustParseAddr("::ffff:10.0.5.1")

	b.Run("IPv4Hit", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = matcher.Contains(ipV4Hit)
		}
	})

	b.Run("IPv4Miss", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = matcher.Contains(ipV4Miss)
		}
	})

	b.Run("IPv6Hit", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = matcher.Contains(ipV6Hit)
		}
	})

	b.Run("IPv4MappedIPv6Hit", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = matcher.Contains(ipV4Mapped)
		}
	})
}

func BenchmarkMMDBLookup(b *testing.B) {
	dir := b.TempDir()
	mmdbPath := filepath.Join(dir, "test.mmdb")

	tb := newTestMMDBBuilder(4)
	off := tb.addData(mmdbCountryRecord("US"))
	tb.insertPrefix(netip.MustParsePrefix("10.0.0.0/16"), off)
	mmdbBytes := tb.build()
	require.NoError(b, os.WriteFile(mmdbPath, mmdbBytes, 0644))

	reg := NewRegistry(slog.New(slog.DiscardHandler))
	defer reg.Close()

	handle, err := reg.OpenMMDB(mmdbPath, 0, []string{"US"}, MMDBOptions{})
	require.NoError(b, err)
	defer handle.Release()

	ipV4Hit := netip.MustParseAddr("10.0.1.1")
	ipV4Miss := netip.MustParseAddr("192.168.1.1")
	ipV6OnV4 := netip.MustParseAddr("2001:db8::1")
	ipV6Alias := netip.MustParseAddr("2002::1")

	b.Run("IPv4Hit", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = handle.Contains(ipV4Hit)
		}
	})

	b.Run("IPv4Miss", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = handle.Contains(ipV4Miss)
		}
	})

	b.Run("IPv6OnIPv4ShortCircuit", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = handle.Contains(ipV6OnV4)
		}
	})

	b.Run("IPv6AliasShortCircuit", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = handle.Contains(ipV6Alias)
		}
	})
}

func TestLookupZeroAllocs(t *testing.T) {
	var buf []byte
	for i := 0; i < 1000; i++ {
		pfx := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i / 256), byte(i % 256), 0}), 24)
		buf = append(buf, []byte(pfx.String()+"\n")...)
	}
	matcher, err := ParseCIDR(bytes.NewReader(buf), 20000, CIDRBounds{})
	require.NoError(t, err)

	ip := netip.MustParseAddr("10.0.0.1")

	allocs := testing.AllocsPerRun(1000, func() {
		_ = matcher.Contains(ip)
	})
	if allocs > 0 {
		t.Errorf("expected 0 allocs/op for CIDRMatcher.Contains, got %f", allocs)
	}
}
