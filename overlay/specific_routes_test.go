//go:build e2e_testing

package overlay

import (
	"log/slog"
	"net/netip"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpecificRoutesProvider(t *testing.T) {
	// 1. Verify UserDevice does NOT satisfy SpecificRoutesProvider
	var d Device
	d, err := NewUserDevice(nil)
	require.NoError(t, err)
	_, ok := d.(SpecificRoutesProvider)
	assert.False(t, ok)

	// 2. Test specificRoutesFromTree and TestTun SpecificRoutesFor
	rt := &bart.Table[routing.Gateways]{}
	defaultPfx := netip.MustParsePrefix("0.0.0.0/0")
	splitPfx1 := netip.MustParsePrefix("0.0.0.0/1")
	splitPfx2 := netip.MustParsePrefix("128.0.0.0/1")
	specificPfx := netip.MustParsePrefix("192.168.1.0/24")

	gwDefault := routing.Gateways{routing.NewGateway(netip.MustParseAddr("10.0.0.1"), 1)}
	gwSplit := routing.Gateways{routing.NewGateway(netip.MustParseAddr("10.0.0.2"), 1)}
	gwSpecific := routing.Gateways{routing.NewGateway(netip.MustParseAddr("10.0.0.3"), 1)}

	rt.Insert(splitPfx1, gwSplit)
	rt.Insert(splitPfx2, gwSplit)
	rt.Insert(specificPfx, gwSpecific)
	rt.Insert(defaultPfx, gwDefault)

	testTun := &TestTun{
		routeTree: rt,
		l:         slog.Default(),
	}

	// 0.0.0.0/0 alone returns nil from SpecificRoutesFor, but RoutesFor returns default
	rtNoDefault := &bart.Table[routing.Gateways]{}
	rtNoDefault.Insert(defaultPfx, gwDefault)
	testTunDefaultOnly := &TestTun{
		routeTree: rtNoDefault,
		l:         slog.Default(),
	}
	ipDefault := netip.MustParseAddr("8.8.8.8") // matches 0.0.0.0/0
	assert.Nil(t, testTunDefaultOnly.SpecificRoutesFor(ipDefault))
	assert.NotEmpty(t, testTunDefaultOnly.RoutesFor(ipDefault))

	// ::/0 (invalid or unmapped / default)
	ip6Default := netip.MustParseAddr("::")
	rt.Insert(netip.MustParsePrefix("::/0"), gwDefault)
	assert.Nil(t, testTun.SpecificRoutesFor(ip6Default))

	// Split default (/1) returns gateway
	ipSplit := netip.MustParseAddr("100.0.0.1") // matches 0.0.0.0/1
	assert.Equal(t, gwSplit, testTun.SpecificRoutesFor(ipSplit))

	// Specific /24 wins over /0 default
	ipSpecific := netip.MustParseAddr("192.168.1.50")
	assert.Equal(t, gwSpecific, testTun.SpecificRoutesFor(ipSpecific))

	// Unmatched IP returns nil (with only 0.0.0.0/0 and specific routes, an IP outside 0.0.0.0/1 and 128.0.0.0/1 and 192.168.1.0/24? Wait, 0.0.0.0/0 covers ALL IPv4 addresses! So Lookup/LookupPrefixLPM on any IPv4 address matches 0.0.0.0/0 if no more specific prefix matches!)
	// To test unmatched / nil return when NO route matches at all, we use a fresh table or clear table without 0.0.0.0/0.
	rtNoDefault2 := &bart.Table[routing.Gateways]{}
	testTunNoDefault := &TestTun{
		routeTree: rtNoDefault2,
		l:         slog.Default(),
	}
	ipUnmatched := netip.MustParseAddr("10.99.99.99")
	assert.Nil(t, testTunNoDefault.SpecificRoutesFor(ipUnmatched))

	// Nil tree / invalid IP returns nil
	assert.Nil(t, specificRoutesFromTree(nil, ipSpecific))
	assert.Nil(t, specificRoutesFromTree(rt, netip.Addr{}))

	// IPv4-mapped IPv6 unmaps cleanly
	mappedIp := netip.MustParseAddr("::ffff:192.168.1.50")
	assert.Equal(t, gwSpecific, testTun.SpecificRoutesFor(mappedIp))
}
