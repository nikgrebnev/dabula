package nebula

import (
	"context"
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type shutdownableDevice struct {
	shutdownOnce sync.Once
	closeOnce    sync.Once
	shutdownCh   chan struct{}
	closed       atomic.Bool
	onEvent      func(string)
}

func newShutdownableDevice(onEvent func(string)) *shutdownableDevice {
	return &shutdownableDevice{
		shutdownCh: make(chan struct{}),
		onEvent:    onEvent,
	}
}

func (d *shutdownableDevice) Read() ([]tio.Packet, error) {
	<-d.shutdownCh
	return nil, os.ErrClosed
}

func (d *shutdownableDevice) Write(p []byte) (int, error) {
	if d.closed.Load() {
		return 0, os.ErrClosed
	}
	return len(p), nil
}

func (d *shutdownableDevice) Shutdown() error {
	d.shutdownOnce.Do(func() {
		if d.onEvent != nil {
			d.onEvent("tun_shutdown")
		}
		close(d.shutdownCh)
	})
	return nil
}

func (d *shutdownableDevice) Close() error {
	_ = d.Shutdown()
	d.closeOnce.Do(func() {
		if d.onEvent != nil {
			d.onEvent("tun_close")
		}
		d.closed.Store(true)
	})
	return nil
}

func (d *shutdownableDevice) Activate() error                       { return nil }
func (d *shutdownableDevice) Networks() []netip.Prefix              { return nil }
func (d *shutdownableDevice) Name() string                          { return "shutdownable" }
func (d *shutdownableDevice) RoutesFor(netip.Addr) routing.Gateways { return nil }
func (d *shutdownableDevice) Queues(int) ([]tio.Queue, error)       { return []tio.Queue{d}, nil }

type shutdownableConn struct {
	fakeConn
	shutdownOnce sync.Once
	closeOnce    sync.Once
	shutdownCh   chan struct{}
	onEvent      func(string)
}

func newShutdownableConn(onEvent func(string)) *shutdownableConn {
	return &shutdownableConn{
		shutdownCh: make(chan struct{}),
		onEvent:    onEvent,
	}
}

func (c *shutdownableConn) Shutdown() error {
	c.shutdownOnce.Do(func() {
		if c.onEvent != nil {
			c.onEvent("udp_shutdown")
		}
		close(c.shutdownCh)
	})
	return nil
}

func (c *shutdownableConn) Close() error {
	_ = c.Shutdown()
	c.closeOnce.Do(func() {
		if c.onEvent != nil {
			c.onEvent("udp_close")
		}
		c.closed = true
	})
	return nil
}

func newTestExitNatForClose(t *testing.T, onSendReply func()) *exitNat {
	t.Helper()
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("exit_nat:\n  enabled: true\n"))
	pol, err := parseExitNatPolicy(c)
	require.NoError(t, err)

	vpnNets := new(bart.Lite)
	vpnNets.Insert(netip.MustParsePrefix("10.42.0.0/16"))
	en, err := newExitNat(context.Background(), exitNatOptions{
		Policy:      pol,
		VpnNetworks: vpnNets,
		Logger:      l,
		SendReply: func(netip.Addr, []byte) {
			if onSendReply != nil {
				onSendReply()
			}
		},
	})
	require.NoError(t, err)
	return en
}

func TestInterface_Close_OrderWithShutdownerAndExitNat(t *testing.T) {
	var mu sync.Mutex
	var events []string
	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	dev := newShutdownableDevice(record)
	conn := newShutdownableConn(record)
	en := newTestExitNatForClose(t, nil)

	f := &Interface{
		inside:  dev,
		outside: conn,
		writers: []udp.Conn{conn},
		exitNat: en,
		l:       test.NewLogger(),
	}
	f.wg.Add(1)

	// Simulate active TUN and UDP reader goroutines tracked by f.readers.
	f.readers.Add(2)
	go func() {
		defer f.readers.Done()
		_, _ = dev.Read()
		record("tun_reader_exit")
	}()
	go func() {
		defer f.readers.Done()
		<-conn.shutdownCh
		record("udp_reader_exit")
	}()

	start := time.Now()
	require.NoError(t, f.Close())
	elapsed := time.Since(start)

	assert.Less(t, elapsed, time.Second, "Interface.Close should not hit readerShutdownTimeout")
	assert.True(t, dev.closed.Load())
	assert.True(t, conn.closed)

	// Verify shutdown wakes readers BEFORE readers finish, and deferred closes run AFTER readers exit.
	idx := make(map[string]int, len(events))
	for i, ev := range events {
		idx[ev] = i
	}
	require.Contains(t, idx, "udp_shutdown")
	require.Contains(t, idx, "tun_shutdown")
	require.Contains(t, idx, "udp_reader_exit")
	require.Contains(t, idx, "tun_reader_exit")
	require.Contains(t, idx, "udp_close")
	require.Contains(t, idx, "tun_close")

	assert.Less(t, idx["udp_shutdown"], idx["udp_reader_exit"])
	assert.Less(t, idx["tun_shutdown"], idx["tun_reader_exit"])
	assert.Less(t, idx["udp_reader_exit"], idx["udp_close"])
	assert.Less(t, idx["tun_reader_exit"], idx["tun_close"])
	assert.Less(t, idx["udp_reader_exit"], idx["tun_close"])
	assert.Less(t, idx["tun_reader_exit"], idx["udp_close"])

	// exitNat must already be closed when Interface.Close returns.
	en.closeMu.RLock()
	exitNatClosed := en.closing
	en.closeMu.RUnlock()
	assert.True(t, exitNatClosed)

	require.NoError(t, f.wait())
}

func TestInterface_Close_WaitsForReadersWithoutShutdowner(t *testing.T) {
	dev := newFakeDevice()
	conn := &fakeConn{}
	en := newTestExitNatForClose(t, nil)

	f := &Interface{
		inside:  dev,
		outside: conn,
		writers: []udp.Conn{conn},
		exitNat: en,
		l:       test.NewLogger(),
	}
	f.wg.Add(1)

	var readerExited atomic.Bool
	f.readers.Add(1)
	go func() {
		defer f.readers.Done()
		_, err := dev.Read()
		assert.ErrorIs(t, err, io.EOF)
		time.Sleep(30 * time.Millisecond)
		readerExited.Store(true)
	}()

	start := time.Now()
	require.NoError(t, f.Close())
	elapsed := time.Since(start)

	assert.True(t, readerExited.Load(), "Interface.Close must wait for readers even when len(deferred) == 0")
	assert.Less(t, elapsed, time.Second, "Interface.Close should complete promptly without hitting readerShutdownTimeout")
	assert.True(t, dev.closed)
	assert.True(t, conn.closed)

	en.closeMu.RLock()
	exitNatClosed := en.closing
	en.closeMu.RUnlock()
	assert.True(t, exitNatClosed)

	require.NoError(t, f.wait())
}

func TestInterface_Close_ExitNatClosesBeforeDeferredTunClose(t *testing.T) {
	var en *exitNat
	var exitNatClosedAtTunClose atomic.Bool

	dev := newShutdownableDevice(func(ev string) {
		if ev == "tun_close" {
			en.closeMu.RLock()
			exitNatClosedAtTunClose.Store(en.closing)
			en.closeMu.RUnlock()
		}
	})
	en = newTestExitNatForClose(t, nil)

	f := &Interface{
		inside:  dev,
		exitNat: en,
		l:       test.NewLogger(),
	}
	f.wg.Add(1)

	f.readers.Add(1)
	go func() {
		defer f.readers.Done()
		_, _ = dev.Read()
	}()

	start := time.Now()
	require.NoError(t, f.Close())
	assert.Less(t, time.Since(start), time.Second)
	assert.True(t, exitNatClosedAtTunClose.Load(), "exitNat.Close must complete before deferred inside.Close")
	require.NoError(t, f.wait())
}
