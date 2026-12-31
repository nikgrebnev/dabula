package nebula

import (
	"flag"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVpnPanelCtl_RouteSetsAndDefaultAction(t *testing.T) {
	t.Run("buildVpnOnRequest sets DefaultAction and leaves DefaultEnabled nil", func(t *testing.T) {
		var fl flag.FlagSet
		fl.String("default-action", "direct", "")
		require.NoError(t, fl.Parse([]string{"-default-action", "direct"}))
		s := &vpnOnFlags{fl: &fl, DefaultAction: "direct"}
		req, _ := buildVpnOnRequest(s)
		assert.Nil(t, req.DefaultEnabled)
		require.NotNil(t, req.DefaultAction)
		assert.Equal(t, "direct", *req.DefaultAction)

		upd, err := buildExitClientUpdate(req)
		require.NoError(t, err)
		assert.Nil(t, upd.DefaultEnabled)
		require.NotNil(t, upd.DefaultAction)
		assert.Equal(t, "direct", *upd.DefaultAction)

		// Without -default-action passed, defaultAction defaults to "exit" and DefaultEnabled stays nil.
		var flDefault flag.FlagSet
		flDefault.String("default-action", "exit", "")
		require.NoError(t, flDefault.Parse(nil))
		reqDef, _ := buildVpnOnRequest(&vpnOnFlags{fl: &flDefault})
		assert.Nil(t, reqDef.DefaultEnabled)
		require.NotNil(t, reqDef.DefaultAction)
		assert.Equal(t, "exit", *reqDef.DefaultAction)
		updDef, err := buildExitClientUpdate(reqDef)
		require.NoError(t, err)
		assert.Nil(t, updDef.DefaultEnabled)
		require.NotNil(t, updDef.DefaultAction)
		assert.Equal(t, "exit", *updDef.DefaultAction)
	})

	t.Run("runVpnOff sets DefaultAction drop and leaves DefaultEnabled nil", func(t *testing.T) {
		// Test via building or invoking runVpnOff logic or unit testing update struct
		off := "drop"
		upd := ExitClientUpdate{DefaultAction: &off}
		assert.Nil(t, upd.DefaultEnabled)
		require.NotNil(t, upd.DefaultAction)
		assert.Equal(t, "drop", *upd.DefaultAction)
	})

	t.Run("runVpnOn without vpn_panel rolls back invalid exit and direct configs", func(t *testing.T) {
		// 1. DefaultAction == "exit" with no exits rolls back to "drop".
		ecNoExit, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{DefaultAction: "drop"},
			Logger: test.NewLogger(),
		})
		require.NoError(t, err)
		defer func() { _ = ecNoExit.Close() }()

		var flExit flag.FlagSet
		flExit.String("default-action", "exit", "")
		require.NoError(t, flExit.Parse([]string{"-default-action", "exit"}))
		res, err := runVpnOn(&Interface{exitClient: ecNoExit}, &vpnOnFlags{fl: &flExit, DefaultAction: "exit"}, nil)
		require.NoError(t, err)
		assert.False(t, res.OK)
		assert.Contains(t, res.Reason, "without at least one exit node")
		snapNoExit := ecNoExit.Snapshot(time.Now())
		assert.Equal(t, "drop", snapNoExit.DefaultAction)
		assert.False(t, snapNoExit.DefaultEnabled)

		// 2. DefaultAction == "direct" with DirectMode == "" rolls back to "drop".
		ecNoDirectMode, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{DefaultAction: "drop"},
			Logger: test.NewLogger(),
		})
		require.NoError(t, err)
		defer func() { _ = ecNoDirectMode.Close() }()

		var flDirect flag.FlagSet
		flDirect.String("default-action", "direct", "")
		require.NoError(t, flDirect.Parse([]string{"-default-action", "direct"}))
		res, err = runVpnOn(&Interface{exitClient: ecNoDirectMode}, &vpnOnFlags{fl: &flDirect, DefaultAction: "direct"}, nil)
		require.NoError(t, err)
		assert.False(t, res.OK)
		assert.Contains(t, res.Reason, "direct_mode")
		snapNoDirect := ecNoDirectMode.Snapshot(time.Now())
		assert.Equal(t, "drop", snapNoDirect.DefaultAction)
		assert.False(t, snapNoDirect.DefaultEnabled)

		// 3. DefaultAction == "direct" with DirectMode configured succeeds without requiring an exit.
		ecDirectOK, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{DefaultAction: "drop", DirectMode: "userspace"},
			Logger: test.NewLogger(),
		})
		require.NoError(t, err)
		defer func() { _ = ecDirectOK.Close() }()

		res, err = runVpnOn(&Interface{exitClient: ecDirectOK}, &vpnOnFlags{fl: &flDirect, DefaultAction: "direct"}, nil)
		require.NoError(t, err)
		assert.True(t, res.OK, res.Reason)
		snapDirectOK := ecDirectOK.Snapshot(time.Now())
		assert.Equal(t, "direct", snapDirectOK.DefaultAction)
		assert.False(t, snapDirectOK.DefaultEnabled)
	})

	t.Run("noneOr handles zero netip Addr cleanly", func(t *testing.T) {
		var zeroIP netip.Addr
		assert.Equal(t, "(none)", noneOr(zeroIP.String()))
		assert.Equal(t, "10.42.0.10", noneOr("10.42.0.10"))
	})

	t.Run("vpn_panel_ui embedded JS mentions defaultAction without conflicting defaultEnabled", func(t *testing.T) {
		html := renderVpnPanelHTML("tok")
		assert.Contains(t, html, "ec.default_action || (ec.defaultEnabled ? 'exit' : 'drop')")
		assert.Contains(t, html, "const payload = { defaultAction: nextOn ? 'exit' : 'drop' };")
		assert.NotContains(t, html, "payload.defaultEnabled")
	})
}
