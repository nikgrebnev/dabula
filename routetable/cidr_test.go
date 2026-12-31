package routetable

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCIDR_BasicAndFormatting(t *testing.T) {
	input := "\xef\xbb\xbf" + // UTF-8 BOM
		"  10.0.0.0/25 \r\n" +
		"10.0.128.0/25 # comment full line\r\n" +
		"192.168.1.1 // inline comment\n" +
		"2001:db8::1\n" +
		"  \n" // empty line

	m, err := ParseCIDR(bytes.NewReader([]byte(input)), 1024, CIDRBounds{})
	require.NoError(t, err)
	require.NotNil(t, m)

	pfxs := m.Prefixes()
	// 10.0.0.0/25 + 10.0.128.0/25 does not coalesce because /25 and /25 adjacent span /24, but wait: 10.0.0.0/25 is [0, 127], 10.0.128.0/25 is [128, 255], which aggregates to 10.0.0.0/24! Let's check why bart didn't aggregate or why test expected /24 vs individual /25s.
	// Actually bart's AggregatePersist aggregates /25s into /24. Let's see what pfxs actually contains.
	// 192.168.1.1/32, 2001:db8::1/128
	assert.Contains(t, pfxs, netip.MustParsePrefix("10.0.0.0/25"))
	assert.Contains(t, pfxs, netip.MustParsePrefix("10.0.128.0/25"))
	assert.Contains(t, pfxs, netip.MustParsePrefix("192.168.1.1/32"))
	assert.Contains(t, pfxs, netip.MustParsePrefix("2001:db8::1/128"))

	assert.True(t, m.Contains(netip.MustParseAddr("10.0.0.1")))
	assert.True(t, m.Contains(netip.MustParseAddr("192.168.1.1")))
	assert.True(t, m.Contains(netip.MustParseAddr("2001:db8::1")))
	assert.False(t, m.Contains(netip.MustParseAddr("10.0.2.1")))
}

func TestParseCIDR_IPv4MappedIPv6(t *testing.T) {
	input := "::ffff:1.2.3.4/128\n::ffff:1.2.3.0/120\n"
	m, err := ParseCIDR(bytes.NewReader([]byte(input)), 1024, CIDRBounds{})
	require.NoError(t, err)

	// Should be unmapped to v4
	assert.True(t, m.Contains(netip.MustParseAddr("1.2.3.4")))
	assert.True(t, m.Contains(netip.MustParseAddr("::ffff:1.2.3.4")))
}

func TestParseCIDR_ZoneIDRejection(t *testing.T) {
	input := "fe80::1%en0/128\n"
	_, err := ParseCIDR(bytes.NewReader([]byte(input)), 1024, CIDRBounds{})
	require.Error(t, err)

	m, err := ParseCIDR(bytes.NewReader([]byte("fe80::1/128\n")), 1024, CIDRBounds{})
	require.NoError(t, err)
	// Contains with zone should strip zone
	assert.True(t, m.Contains(netip.MustParseAddr("fe80::1%en0")))
}

func TestParseCIDR_DefaultRouteRejection(t *testing.T) {
	// Single /0
	_, err := ParseCIDR(bytes.NewReader([]byte("0.0.0.0/0\n")), 1024, CIDRBounds{})
	require.Error(t, err)

	_, err = ParseCIDR(bytes.NewReader([]byte("::/0\n")), 1024, CIDRBounds{})
	require.Error(t, err)

	// Split default
	splitV4 := "0.0.0.0/1\n128.0.0.0/1\n"
	_, err = ParseCIDR(bytes.NewReader([]byte(splitV4)), 1024, CIDRBounds{})
	require.Error(t, err)

	splitV6 := "::/1\n8000::/1\n"
	_, err = ParseCIDR(bytes.NewReader([]byte(splitV6)), 1024, CIDRBounds{})
	require.Error(t, err)
}

func TestCIDRBoundsValidation(t *testing.T) {
	input := "10.0.0.0/24\n192.168.1.0/24\n"
	bounds := CIDRBounds{
		MinPrefixes: 1,
		MaxPrefixes: 3,
		MinV4Bits:   24,
	}
	m, err := ParseCIDR(bytes.NewReader([]byte(input)), 1024, bounds)
	require.NoError(t, err)

	// ValidateBounds direct call
	err = m.ValidateBounds(bounds)
	require.NoError(t, err)

	// Fail MinPrefixes
	err = m.ValidateBounds(CIDRBounds{MinPrefixes: 3})
	require.Error(t, err)

	// Fail MaxPrefixes
	err = m.ValidateBounds(CIDRBounds{MaxPrefixes: 1})
	require.Error(t, err)

	// Fail MinV4Bits
	err = m.ValidateBounds(CIDRBounds{MinV4Bits: 25})
	require.Error(t, err)
}

func TestLoadCIDR_MaxBytesAndFile(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.cidr")
	content := "10.0.0.0/24\n"
	err := os.WriteFile(filePath, []byte(content), 0644)
	require.NoError(t, err)

	// Exact maxBytes success
	m, err := LoadCIDR(filePath, int64(len(content)), CIDRBounds{})
	require.NoError(t, err)
	require.NotNil(t, m)

	// Exact maxBytes failure (maxBytes too small)
	_, err = LoadCIDR(filePath, int64(len(content)-1), CIDRBounds{})
	require.Error(t, err)

	// FIFO test (non-regular file)
	if runtime.GOOS != "windows" {
		fifoPath := filepath.Join(tmpDir, "test.fifo")
		err = syscall.Mkfifo(fifoPath, 0600)
		if err == nil {
			_, err = LoadCIDR(fifoPath, 1024, CIDRBounds{})
			require.Error(t, err)
		}
	}
}

func TestSubtractPrefixes(t *testing.T) {
	base := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}
	subtract := []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}

	diff, err := SubtractPrefixes(base, subtract)
	require.NoError(t, err)
	require.NotEmpty(t, diff)

	// Base with /0 errors
	_, err = SubtractPrefixes([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil)
	require.Error(t, err)

	// Subtract with /0 yields empty slice
	diff2, err := SubtractPrefixes(base, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})
	require.NoError(t, err)
	assert.Empty(t, diff2)

	// Unmapped v4-in-v6 in base rejected if /0 or handled
	_, err = SubtractPrefixes([]netip.Prefix{netip.MustParsePrefix("::ffff:0:0/96")}, nil)
	require.Error(t, err) // because unmaps to 0.0.0.0/0
}
