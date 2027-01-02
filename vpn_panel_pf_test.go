package nebula

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVpnPanel_PFDirectDNSUpstreamsAndLoopbackFilter(t *testing.T) {
	t.Run("desiredPinnedDNSIPs skips loopback addresses", func(t *testing.T) {
		loop := netip.MustParseAddr("127.0.0.1")
		loop6 := netip.MustParseAddr("::1")
		pub := netip.MustParseAddr("1.1.1.1")

		assert.Nil(t, desiredPinnedDNSIPs("direct", true, []netip.Addr{loop, loop6}))
		assert.Equal(t, []netip.Addr{pub}, desiredPinnedDNSIPs("direct", true, []netip.Addr{loop, pub, loop6}))
	})

	t.Run("collectExitClientPFRoutePolicy skips loopback dnsServers under default_action direct", func(t *testing.T) {
		snap := ExitClientSnapshot{DefaultAction: "direct"}
		pol := collectExitClientPFRoutePolicy(nil, snap, true, []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("::1"),
		}, false)
		assert.Empty(t, pol.ViaStaticNets)
	})

	t.Run("generateDarwinPFConf emits root-only port 53 pass rule for DirectDNSUpstreams under killswitch", func(t *testing.T) {
		conf, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:             "utun7",
			Killswitch:         true,
			BlockIPv6:          true,
			DefaultAction:      "exit",
			UnderlayGW:         netip.MustParseAddr("192.168.0.1"),
			ViaStaticNets:      []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
			DirectDNSUpstreams: []netip.Addr{netip.MustParseAddr("77.88.8.8"), netip.MustParseAddr("1.1.1.1")},
		})
		require.NoError(t, err)

		rule := "pass out quick inet proto { udp tcp } to { 1.1.1.1, 77.88.8.8 } port 53 user 0 keep state"
		assert.Contains(t, conf, rule)

		idxRootDNS := strings.Index(conf, rule)
		idxViaStatic := strings.Index(conf, "block drop out quick inet to <via_static_nets>")
		idxBlockAll := strings.Index(conf, "block drop out quick all")
		require.Positive(t, idxRootDNS)
		assert.Less(t, idxRootDNS, idxViaStatic)
		assert.Less(t, idxRootDNS, idxBlockAll)

		noKS, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:             "utun7",
			Killswitch:         false,
			BlockIPv6:          true,
			DirectDNSUpstreams: []netip.Addr{netip.MustParseAddr("77.88.8.8")},
		})
		require.NoError(t, err)
		assert.NotContains(t, noKS, "user 0 keep state")
	})
}
