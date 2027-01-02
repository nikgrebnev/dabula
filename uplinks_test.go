package nebula

import (
	"bytes"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_ParseUplinks(t *testing.T) {
	two := `listen:
  uplinks:
    - {name: wan1, port: 4242}
    - {name: wan2, host: 192.0.2.1, mark: "0x5b"}
`
	tests := []struct {
		name     string
		yaml     string
		routines int
		want     []uplinkConfig
		err      string
	}{
		{name: "no key", yaml: "listen: {port: 4242}", routines: 1},
		{name: "empty list", yaml: "listen: {uplinks: []}", routines: 1},
		{name: "two uplinks, one routine", yaml: two, routines: 1, want: []uplinkConfig{
			{Name: "wan1", Host: "0.0.0.0", Port: 4242},
			{Name: "wan2", Host: "192.0.2.1", Mark: 0x5b},
		}},
		{name: "two routines", yaml: two, routines: 2, err: "needs routines: 1, got 2"},
		{name: "numeric mark", yaml: "listen: {uplinks: [{name: a, mark: 101}]}", routines: 1,
			want: []uplinkConfig{{Name: "a", Host: "0.0.0.0", Mark: 101}}},
		{name: "unquoted hex mark", yaml: "listen: {uplinks: [{name: a, mark: 0x5b}]}", routines: 1,
			want: []uplinkConfig{{Name: "a", Host: "0.0.0.0", Mark: 0x5b}}},
		{name: "negative mark", yaml: "listen: {uplinks: [{name: a, mark: -1}]}", routines: 1,
			err: `listen.uplinks[0] "a": bad mark`},
		{name: "negative string mark", yaml: `listen: {uplinks: [{name: a, mark: "-0x1"}]}`, routines: 1,
			err: `listen.uplinks[0] "a": bad mark`},
		{name: "garbage mark", yaml: `listen: {uplinks: [{name: a, mark: "x"}]}`, routines: 1,
			err: `listen.uplinks[0] "a": bad mark`},
		{name: "bad port", yaml: "listen: {uplinks: [{name: a, port: 70000}]}", routines: 1,
			err: `listen.uplinks[0] "a": bad port`},
		{name: "empty name", yaml: "listen: {uplinks: [{name: a}, {port: 1}]}", routines: 1,
			err: `listen.uplinks[1] "": name is empty`},
		{name: "repeated name", yaml: "listen: {uplinks: [{name: a}, {name: a}]}", routines: 1,
			err: `listen.uplinks[1] "a": name repeats uplink 0`},
		{name: "too many", yaml: "listen: {uplinks: [{name: a}, {name: b}, {name: c}, {name: d}, {name: e}]}", routines: 1,
			err: "5 entries, at most 4"},
		{name: "same host:port", yaml: "listen: {uplinks: [{name: a, port: 4242}, {name: b, port: 4242}]}", routines: 1,
			err: `listen.uplinks[1] "b": 0.0.0.0:4242 is already used by uplink 0 "a"`},
		{name: "same host, both port 0", yaml: "listen: {uplinks: [{name: a}, {name: b}]}", routines: 1,
			want: []uplinkConfig{{Name: "a", Host: "0.0.0.0"}, {Name: "b", Host: "0.0.0.0"}}},
		{name: "lighthouse without fixed primary port", yaml: "lighthouse: {am_lighthouse: true}\nlisten: {uplinks: [{name: u0}]}", routines: 1,
			err: "primary uplink must set a fixed port on a lighthouse"},
		{name: "lighthouse with fixed u0 and random u1..u3", yaml: "lighthouse: {am_lighthouse: true}\nlisten:\n  uplinks:\n    - {name: u0, port: 4242}\n    - {name: u1, port: 0}\n    - {name: u2}\n    - {name: u3, port: 4243}\n", routines: 1,
			want: []uplinkConfig{
				{Name: "u0", Host: "0.0.0.0", Port: 4242},
				{Name: "u1", Host: "0.0.0.0", Port: 0},
				{Name: "u2", Host: "0.0.0.0", Port: 0},
				{Name: "u3", Host: "0.0.0.0", Port: 4243},
			}},
		{name: "lighthouse with too many uplinks", yaml: "lighthouse: {am_lighthouse: true}\nlisten: {uplinks: [{name: a, port: 4242}, {name: b}, {name: c}, {name: d}, {name: e}]}", routines: 1,
			err: "5 entries, at most 4"},
		{name: "lighthouse with multiple routines", yaml: "lighthouse: {am_lighthouse: true}\nlisten: {uplinks: [{name: a, port: 4242}, {name: b}]}", routines: 2,
			err: "needs routines: 1, got 2"},
		{name: "not a list", yaml: "listen: {uplinks: {name: a}}", routines: 1, err: "must be a list"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := config.NewC(test.NewLogger())
			require.NoError(t, c.LoadString(tt.yaml))
			got, err := parseUplinks(c, tt.routines)
			if tt.err != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_ExtraUplinkConns(t *testing.T) {
	f := &Interface{}
	assert.Nil(t, f.extraUplinkConns(), "no uplinks")
	f.uplinks = []UplinkConn{{Name: "a"}}
	assert.Nil(t, f.extraUplinkConns(), "uplink 0 is writers[0] and never extra")
	f.uplinks = append(f.uplinks, UplinkConn{Name: "b"}, UplinkConn{Name: "c"})
	assert.Len(t, f.extraUplinkConns(), 2)
}

func Test_WarnUplinksReload(t *testing.T) {
	var buf bytes.Buffer
	l := test.NewLoggerWithOutput(&buf)
	c := config.NewC(l)
	c.RegisterReloadCallback(func(c *config.C, _ *config.Reload) {
		warnUplinksReload(l)(c)
	})

	require.NoError(t, c.LoadString("listen:\n  uplinks:\n    - {name: wan1, port: 4242}\n"))
	assert.NotContains(t, buf.String(), "listen.uplinks changed")

	res := c.ReloadConfigString("listen:\n  uplinks:\n    - {name: wan1, port: 4242}\n")
	require.NoError(t, res.Err)
	assert.NotContains(t, buf.String(), "listen.uplinks changed")

	res = c.ReloadConfigString("listen:\n  uplinks:\n    - {name: wan1, port: 4243}\n")
	require.NoError(t, res.Err)
	assert.Contains(t, buf.String(), "listen.uplinks changed; restart nebula to apply")
}

func Test_ParsePreferredUplinks(t *testing.T) {
	uplinks := []UplinkConn{{Name: "wan1"}, {Name: "wan2"}}

	t.Run("no uplinks skips cleanly without warning", func(t *testing.T) {
		var logs bytes.Buffer
		l := slog.New(slog.NewTextHandler(&logs, nil))
		c := config.NewC(l)
		require.NoError(t, c.LoadString("listen:\n  preferred_uplinks:\n    wan2:\n      - 192.168.110.11\n"))
		assert.Nil(t, parsePreferredUplinks(c, nil, l))
		assert.Empty(t, logs.String())
	})

	t.Run("bare IP, CIDR, IPv6, and longest-prefix match", func(t *testing.T) {
		var logs bytes.Buffer
		l := slog.New(slog.NewTextHandler(&logs, nil))
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`listen:
  preferred_uplinks:
    wan1:
      - 192.168.110.0/24
    wan2:
      - 192.168.110.11
      - 192.168.110.12/32
      - fd00::10
`))
		rules := parsePreferredUplinks(c, uplinks, l)
		require.Len(t, rules, 4)
		assert.Empty(t, logs.String())

		cm := &connectionManager{l: l}
		cm.preferredUplinks.Store(&rules)

		up, ok := cm.preferredUplinkFor(netip.MustParseAddr("192.168.110.11"))
		assert.True(t, ok)
		assert.Equal(t, uint8(1), up, "host /32 rule must win over /24")

		up, ok = cm.preferredUplinkFor(netip.MustParseAddr("192.168.110.12"))
		assert.True(t, ok)
		assert.Equal(t, uint8(1), up)

		up, ok = cm.preferredUplinkFor(netip.MustParseAddr("192.168.110.99"))
		assert.True(t, ok)
		assert.Equal(t, uint8(0), up, "/24 fallback must match wan1")

		up, ok = cm.preferredUplinkFor(netip.MustParseAddr("fd00::10"))
		assert.True(t, ok)
		assert.Equal(t, uint8(1), up)

		_, ok = cm.preferredUplinkFor(netip.MustParseAddr("192.168.111.11"))
		assert.False(t, ok)
	})

	t.Run("unknown uplink and invalid IP warn and skip without error", func(t *testing.T) {
		var logs bytes.Buffer
		l := slog.New(slog.NewTextHandler(&logs, nil))
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`listen:
  preferred_uplinks:
    bogus:
      - 192.168.110.11
    wan2:
      - not-an-ip
      - 192.168.110.20
`))
		rules := parsePreferredUplinks(c, uplinks, l)
		require.Len(t, rules, 1)
		assert.Equal(t, uint8(1), rules[0].uplink)
		assert.Equal(t, netip.MustParsePrefix("192.168.110.20/32"), rules[0].prefix)
		assert.Contains(t, logs.String(), "Unknown uplink in listen.preferred_uplinks")
		assert.Contains(t, logs.String(), "Invalid IP/CIDR in listen.preferred_uplinks")

		logs.Reset()
		validatePreferredUplinksConfig(c, []uplinkConfig{{Name: "wan1"}, {Name: "wan2"}}, l)
		assert.Contains(t, logs.String(), "Unknown uplink in listen.preferred_uplinks")
		assert.Contains(t, logs.String(), "Invalid IP/CIDR in listen.preferred_uplinks")
	})

	t.Run("map[any]any from generic unmarshaling", func(t *testing.T) {
		var logs bytes.Buffer
		l := slog.New(slog.NewTextHandler(&logs, nil))
		c := config.NewC(l)
		c.Settings = map[string]any{
			"listen": map[string]any{
				"preferred_uplinks": map[any]any{
					"wan2": []any{"192.168.110.30"},
				},
			},
		}
		rules := parsePreferredUplinks(c, uplinks, l)
		require.Len(t, rules, 1)
		assert.Equal(t, uint8(1), rules[0].uplink)
		assert.Equal(t, netip.MustParsePrefix("192.168.110.30/32"), rules[0].prefix)
	})

	t.Run("non-canonical CIDR is masked and []string accepted", func(t *testing.T) {
		var logs bytes.Buffer
		l := slog.New(slog.NewTextHandler(&logs, nil))
		c := config.NewC(l)
		c.Settings = map[string]any{
			"listen": map[string]any{
				"preferred_uplinks": map[string]any{
					"wan2": []string{"192.168.110.55/24"},
				},
			},
		}
		rules := parsePreferredUplinks(c, uplinks, l)
		require.Len(t, rules, 1)
		assert.Equal(t, netip.MustParsePrefix("192.168.110.0/24"), rules[0].prefix)
		assert.Empty(t, logs.String())
	})
}

func Test_PreferredUplinks_HUPReload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(`listen:
  preferred_uplinks:
    wan2:
      - 192.168.110.11
`))
	hm := newHostMap(l)
	cm, err := newConnectionManagerFromConfig(l, c, hm, &Punchy{})
	require.NoError(t, err)
	cm.intf = &Interface{l: l, uplinks: []UplinkConn{{Name: "wan1"}, {Name: "wan2"}}}
	cm.reloadPreferredUplinks(c, true)

	peer := netip.MustParseAddr("192.168.110.11")
	up, ok := cm.preferredUplinkFor(peer)
	require.True(t, ok)
	assert.Equal(t, uint8(1), up)

	// HUP reload changes rule from wan2 to wan1.
	res := c.ReloadConfigString(`listen:
  preferred_uplinks:
    wan1:
      - 192.168.110.11/32
`)
	require.NoError(t, res.Err)
	up, ok = cm.preferredUplinkFor(peer)
	require.True(t, ok)
	assert.Equal(t, uint8(0), up)

	// HUP reload clears rules when listen.preferred_uplinks is absent.
	res = c.ReloadConfigString("listen: {}\n")
	require.NoError(t, res.Err)
	_, ok = cm.preferredUplinkFor(peer)
	assert.False(t, ok, "absent preferred_uplinks on reload must clear rules")

	// HUP reload adds rules back.
	res = c.ReloadConfigString(`listen:
  preferred_uplinks:
    wan2:
      - 192.168.110.0/24
`)
	require.NoError(t, res.Err)
	up, ok = cm.preferredUplinkFor(peer)
	require.True(t, ok)
	assert.Equal(t, uint8(1), up)

	// HUP reload with empty map clears rules.
	res = c.ReloadConfigString(`listen:
  preferred_uplinks: {}
`)
	require.NoError(t, res.Err)
	_, ok = cm.preferredUplinkFor(peer)
	assert.False(t, ok, "empty preferred_uplinks on reload must clear rules")
}
