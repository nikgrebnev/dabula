package overlay

import (
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type shutdownQueueStub struct {
	shutdownOnce sync.Once
	closeOnce    sync.Once
	shutdownCh   chan struct{}
	closed       atomic.Bool
	writeMu      sync.Mutex
	writes       atomic.Int64
}

func newShutdownQueueStub() *shutdownQueueStub {
	return &shutdownQueueStub{
		shutdownCh: make(chan struct{}),
	}
}

func (s *shutdownQueueStub) Read([]byte) (int, error) {
	<-s.shutdownCh
	return 0, os.ErrClosed
}

func (s *shutdownQueueStub) Write(b []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return 0, os.ErrClosed
	}
	s.writes.Add(1)
	return len(b), nil
}

func (s *shutdownQueueStub) Shutdown() error {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})
	return nil
}

func (s *shutdownQueueStub) Close() error {
	_ = s.Shutdown()
	s.closeOnce.Do(func() {
		s.closed.Store(true)
	})
	return nil
}

func TestDisabledTunCloseUnblocksReadAndIsIdempotent(t *testing.T) {
	dev := newDisabledTun([]netip.Prefix{netip.MustParsePrefix("10.1.0.2/24")}, 16, false, test.NewLogger())
	queues, err := dev.Queues(1)
	require.NoError(t, err)
	require.Len(t, queues, 1)

	readErrCh := make(chan error, 1)
	go func() {
		_, rerr := queues[0].Read()
		readErrCh <- rerr
	}()

	require.NoError(t, dev.Close())

	select {
	case rerr := <-readErrCh:
		require.ErrorIs(t, rerr, io.EOF)
	case <-time.After(time.Second):
		t.Fatal("disabledTun.Read did not unblock after Close")
	}

	// Second Close is a safe no-op.
	require.NoError(t, dev.Close())
}

func TestSingleQueueShutdownUnblocksReadBeforeClose(t *testing.T) {
	stub := newShutdownQueueStub()
	q := tio.NewSingleQueue(stub, defaultBatchBufSize)

	readErrCh := make(chan error, 1)
	go func() {
		_, err := q.Read()
		readErrCh <- err
	}()

	// Shutdown must wake the blocked reader while Write still succeeds before Close.
	require.NoError(t, stub.Shutdown())
	// Idempotent second Shutdown.
	require.NoError(t, stub.Shutdown())

	select {
	case err := <-readErrCh:
		require.ErrorIs(t, err, os.ErrClosed)
	case <-time.After(time.Second):
		t.Fatal("single queue Read did not unblock after Shutdown")
	}

	// Concurrent writes remain safe between Shutdown and Close.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 25 {
				n, err := q.Write([]byte{0x45, 0, 0, 20})
				assert.NoError(t, err)
				assert.Equal(t, 4, n)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int64(100), stub.writes.Load())

	require.NoError(t, stub.Close())
	_, err := q.Write([]byte{0x45, 0, 0, 20})
	require.ErrorIs(t, err, os.ErrClosed)
}
