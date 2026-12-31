package routetable

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

type logRecord struct {
	level slog.Level
	msg   string
	attrs map[string]any
}

type captureLogHandler struct {
	mu      sync.Mutex
	records []logRecord
}

func (h *captureLogHandler) Enabled(_ context.Context, _ slog.Level) bool {
	return true
}

func (h *captureLogHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, logRecord{
		level: r.Level,
		msg:   r.Message,
		attrs: attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *captureLogHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureLogHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureLogHandler) countMsg(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if r.msg == msg {
			n++
		}
	}
	return n
}

func writeFileAtomic(t *testing.T, targetPath string, data []byte) {
	t.Helper()
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	require.NoError(t, err)
	tmpPath := tmp.Name()
	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	require.NoError(t, writeErr)
	require.NoError(t, closeErr)
	require.NoError(t, os.Rename(tmpPath, targetPath))
}

func buildTestMMDBBytes(entries map[string]netip.Prefix) []byte {
	b := newTestMMDBBuilder(4)
	for code, pfx := range entries {
		off := b.addData(mmdbCountryRecord(code))
		b.insertPrefix(pfx, off)
	}
	return b.build()
}

func TestRegistry_ConcurrentOpenCIDRCoalescingAndRelease(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "list.cidr")
	require.NoError(t, os.WriteFile(path, []byte("10.10.0.0/16\n192.168.1.0/24\n"), 0o644))

	reg := NewRegistry(slog.New(slog.DiscardHandler))
	t.Cleanup(reg.Close)

	const n = 16
	handles := make([]*Handle, n)
	errs := make([]error, n)

	var ready sync.WaitGroup
	start := make(chan struct{})
	ready.Add(n)
	var wg sync.WaitGroup
	wg.Add(n)

	for i := range n {
		go func(idx int) {
			defer wg.Done()
			ready.Done()
			<-start
			handles[idx], errs[idx] = reg.OpenCIDR(path, 0, CIDRBounds{MinPrefixes: 2})
		}(i)
	}

	ready.Wait()
	close(start)
	wg.Wait()

	for i := range n {
		require.NoError(t, errs[i])
		require.NotNil(t, handles[i])
		assert.True(t, handles[i].Contains(netip.MustParseAddr("10.10.1.2")))
		assert.False(t, handles[i].Contains(netip.MustParseAddr("8.8.8.8")))
	}

	firstMatcher, ok := handles[0].Matcher().(*CIDRMatcher)
	require.True(t, ok)
	for i := 1; i < n; i++ {
		m, ok := handles[i].Matcher().(*CIDRMatcher)
		require.True(t, ok)
		assert.Same(t, firstMatcher, m)
	}

	reg.mu.Lock()
	require.Len(t, reg.backingCache, 1)
	var onlyEntry *backingEntry
	for _, list := range reg.backingCache {
		require.Len(t, list, 1)
		onlyEntry = list[0]
	}
	assert.Equal(t, n, onlyEntry.refCount)
	reg.mu.Unlock()

	// Release one handle -> backing entry remains with refCount == n-1.
	handles[0].Release()
	handles[0].Release() // idempotent

	reg.mu.Lock()
	assert.Len(t, reg.backingCache, 1)
	assert.Equal(t, n-1, onlyEntry.refCount)
	reg.mu.Unlock()

	// Release remaining handles -> backing entry removed from cache.
	for i := 1; i < n; i++ {
		handles[i].Release()
	}

	reg.mu.Lock()
	assert.Empty(t, reg.backingCache)
	reg.mu.Unlock()
}

func TestRegistry_ConcurrentOpenMMDBCoalescingAndIndependentPolicies(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "geo.mmdb")
	raw := buildTestMMDBBytes(map[string]netip.Prefix{
		"RU": netip.MustParsePrefix("10.0.0.0/8"),
		"US": netip.MustParsePrefix("20.0.0.0/8"),
	})
	require.NoError(t, os.WriteFile(path, raw, 0o644))

	reg := NewRegistry(slog.New(slog.DiscardHandler))
	t.Cleanup(reg.Close)

	const n = 12
	handles := make([]*Handle, n)
	errs := make([]error, n)

	var ready sync.WaitGroup
	start := make(chan struct{})
	ready.Add(n)
	var wg sync.WaitGroup
	wg.Add(n)

	for i := range n {
		go func(idx int) {
			defer wg.Done()
			countries := []string{"RU"}
			if idx%2 == 1 {
				countries = []string{"US"}
			}
			ready.Done()
			<-start
			handles[idx], errs[idx] = reg.OpenMMDB(path, 0, countries, MMDBOptions{Verify: true})
		}(i)
	}

	ready.Wait()
	close(start)
	wg.Wait()

	var sharedReader *MMDBReader
	for i := range n {
		require.NoError(t, errs[i])
		require.NotNil(t, handles[i])
		mm, ok := handles[i].Matcher().(*MMDBMatcher)
		require.True(t, ok)
		if sharedReader == nil {
			sharedReader = mm.r
		} else {
			assert.Same(t, sharedReader, mm.r)
		}

		if i%2 == 0 {
			assert.True(t, handles[i].Contains(netip.MustParseAddr("10.1.2.3")))
			assert.False(t, handles[i].Contains(netip.MustParseAddr("20.1.2.3")))
		} else {
			assert.False(t, handles[i].Contains(netip.MustParseAddr("10.1.2.3")))
			assert.True(t, handles[i].Contains(netip.MustParseAddr("20.1.2.3")))
		}
	}

	reg.mu.Lock()
	require.Len(t, reg.backingCache, 1)
	var entry *backingEntry
	for _, list := range reg.backingCache {
		require.Len(t, list, 1)
		entry = list[0]
	}
	assert.Equal(t, n, entry.refCount)
	reg.mu.Unlock()

	for i := 0; i < n/2; i++ {
		handles[i].Release()
	}
	reg.mu.Lock()
	assert.Len(t, reg.backingCache, 1)
	assert.Equal(t, n-n/2, entry.refCount)
	reg.mu.Unlock()

	for i := n / 2; i < n; i++ {
		handles[i].Release()
	}
	reg.mu.Lock()
	assert.Empty(t, reg.backingCache)
	reg.mu.Unlock()
}

func TestRegistry_OpenCIDRBoundsOnCacheHitNoRefLeak(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bounds.cidr")
	require.NoError(t, os.WriteFile(path, []byte("10.0.0.0/24\n10.0.1.0/24\n"), 0o644))

	reg := NewRegistry(slog.New(slog.DiscardHandler))
	t.Cleanup(reg.Close)

	// Cache miss failure must not populate backingCache.
	_, err := reg.OpenCIDR(path, 0, CIDRBounds{MinPrefixes: 50})
	require.Error(t, err)
	reg.mu.Lock()
	assert.Empty(t, reg.backingCache)
	reg.mu.Unlock()

	// Valid open populates cache with refCount == 1.
	h, err := reg.OpenCIDR(path, 0, CIDRBounds{MinPrefixes: 1})
	require.NoError(t, err)
	require.NotNil(t, h)

	// Cache hit with stricter bounds must fail and keep refCount == 1.
	_, err = reg.OpenCIDR(path, 0, CIDRBounds{MinPrefixes: 10})
	require.Error(t, err)
	_, err = reg.OpenCIDR(path, 0, CIDRBounds{MinV4Bits: 25})
	require.Error(t, err)

	reg.mu.Lock()
	require.Len(t, reg.backingCache, 1)
	for _, list := range reg.backingCache {
		require.Len(t, list, 1)
		assert.Equal(t, 1, list[0].refCount)
	}
	reg.mu.Unlock()

	h.Release()
	reg.mu.Lock()
	assert.Empty(t, reg.backingCache)
	reg.mu.Unlock()
}

func TestRegistry_HotReloadCIDRAndSubscribers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watch.cidr")
	require.NoError(t, os.WriteFile(path, []byte("10.0.0.0/24\n"), 0o644))

	logHandler := &captureLogHandler{}
	reg := NewRegistry(slog.New(logHandler))
	t.Cleanup(reg.Close)

	ctx := t.Context()
	reg.Start(ctx)

	h, err := reg.OpenCIDR(path, 15*time.Millisecond, CIDRBounds{MinPrefixes: 1})
	require.NoError(t, err)
	require.True(t, h.Contains(netip.MustParseAddr("10.0.0.42")))

	var sub1Count, sub2Count, sub3Count atomic.Int32
	unsub1 := h.SubscribeOnSwap(func() { sub1Count.Add(1) })
	defer unsub1()
	unsub2 := h.SubscribeOnSwap(func() { sub2Count.Add(1) })
	defer unsub2()
	unsub3 := h.SubscribeOnSwap(func() { sub3Count.Add(1) })
	unsub3()
	unsub3() // idempotent
	unsubNil := h.SubscribeOnSwap(nil)
	unsubNil()

	// Atomic replace to new CIDR set.
	writeFileAtomic(t, path, []byte("192.168.10.0/24\n"))

	require.Eventually(t, func() bool {
		return sub1Count.Load() == 1 && sub2Count.Load() == 1 && h.Contains(netip.MustParseAddr("192.168.10.5"))
	}, 2*time.Second, 10*time.Millisecond)
	assert.False(t, h.Contains(netip.MustParseAddr("10.0.0.42")))
	assert.Equal(t, int32(0), sub3Count.Load())

	reg.mu.Lock()
	require.Len(t, reg.backingCache, 1)
	for _, list := range reg.backingCache {
		require.Len(t, list, 1)
		assert.Equal(t, 1, list[0].refCount)
	}
	reg.mu.Unlock()

	// Corrupt file must log warning, keep previous matcher intact, and not advance lastInfo.
	writeFileAtomic(t, path, []byte("not-a-valid-cidr/99\n"))
	require.Eventually(t, func() bool {
		return logHandler.countMsg("routetable reload failed") >= 1
	}, 2*time.Second, 10*time.Millisecond)

	assert.True(t, h.Contains(netip.MustParseAddr("192.168.10.5")))
	assert.Equal(t, int32(1), sub1Count.Load())
	assert.Equal(t, int32(1), sub2Count.Load())

	// Recover with valid file -> lastInfo was not advanced on error, so reload succeeds.
	writeFileAtomic(t, path, []byte("172.16.0.0/16\n"))
	require.Eventually(t, func() bool {
		return sub1Count.Load() == 2 && sub2Count.Load() == 2 && h.Contains(netip.MustParseAddr("172.16.5.5"))
	}, 2*time.Second, 10*time.Millisecond)
	assert.False(t, h.Contains(netip.MustParseAddr("192.168.10.5")))

	h.Release()
	reg.mu.Lock()
	assert.Empty(t, reg.backingCache)
	reg.mu.Unlock()
}

func TestRegistry_HotReloadMMDBAndSharedReader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watch.mmdb")
	v1 := buildTestMMDBBytes(map[string]netip.Prefix{
		"RU": netip.MustParsePrefix("10.1.0.0/16"),
		"US": netip.MustParsePrefix("20.1.0.0/16"),
	})
	require.NoError(t, os.WriteFile(path, v1, 0o644))

	logHandler := &captureLogHandler{}
	reg := NewRegistry(slog.New(logHandler))
	t.Cleanup(reg.Close)

	hRU, err := reg.OpenMMDB(path, 15*time.Millisecond, []string{"RU"}, MMDBOptions{Verify: true})
	require.NoError(t, err)
	hUS, err := reg.OpenMMDB(path, 15*time.Millisecond, []string{"US"}, MMDBOptions{Verify: true})
	require.NoError(t, err)

	var ruSwaps, usSwaps atomic.Int32
	hRU.SubscribeOnSwap(func() { ruSwaps.Add(1) })
	hUS.SubscribeOnSwap(func() { usSwaps.Add(1) })

	reg.Start(t.Context())

	v2 := buildTestMMDBBytes(map[string]netip.Prefix{
		"RU": netip.MustParsePrefix("10.2.0.0/16"),
		"US": netip.MustParsePrefix("20.2.0.0/16"),
	})
	writeFileAtomic(t, path, v2)

	require.Eventually(t, func() bool {
		return ruSwaps.Load() == 1 && usSwaps.Load() == 1 &&
			hRU.Contains(netip.MustParseAddr("10.2.0.1")) &&
			hUS.Contains(netip.MustParseAddr("20.2.0.1"))
	}, 2*time.Second, 10*time.Millisecond)

	assert.False(t, hRU.Contains(netip.MustParseAddr("10.1.0.1")))
	assert.False(t, hUS.Contains(netip.MustParseAddr("20.1.0.1")))

	mRU, ok := hRU.Matcher().(*MMDBMatcher)
	require.True(t, ok)
	mUS, ok := hUS.Matcher().(*MMDBMatcher)
	require.True(t, ok)
	assert.Same(t, mRU.r, mUS.r)

	reg.mu.Lock()
	require.Len(t, reg.backingCache, 1)
	for _, list := range reg.backingCache {
		require.Len(t, list, 1)
		assert.Equal(t, 2, list[0].refCount)
	}
	reg.mu.Unlock()

	// Corrupt MMDB keeps previous matcher intact.
	writeFileAtomic(t, path, []byte("corrupt-mmdb-bytes"))
	require.Eventually(t, func() bool {
		return logHandler.countMsg("routetable reload failed") >= 1
	}, 2*time.Second, 10*time.Millisecond)
	assert.True(t, hRU.Contains(netip.MustParseAddr("10.2.0.1")))
	assert.True(t, hUS.Contains(netip.MustParseAddr("20.2.0.1")))

	hRU.Release()
	hUS.Release()
}

func TestRegistry_RaceStressReleaseReloadContainsAndOnSwap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stress.cidr")
	require.NoError(t, os.WriteFile(path, []byte("10.0.0.0/24\n"), 0o644))

	reg := NewRegistry(slog.New(slog.DiscardHandler))
	t.Cleanup(reg.Close)
	reg.Start(t.Context())

	const numHandles = 12
	handles := make([]*Handle, numHandles)
	for i := range numHandles {
		h, err := reg.OpenCIDR(path, 5*time.Millisecond, CIDRBounds{})
		require.NoError(t, err)
		handles[i] = h

		// OnSwap callback safely calls Contains and (on even handles) Release.
		idx := i
		h.SubscribeOnSwap(func() {
			_ = h.Contains(netip.MustParseAddr("10.0.0.1"))
			if idx%3 == 0 {
				h.Release()
			}
		})
	}

	stop := make(chan struct{})
	var readersWG sync.WaitGroup
	for i := range 8 {
		readersWG.Add(1)
		go func(id int) {
			defer readersWG.Done()
			addr := netip.MustParseAddr("10.0.0.1")
			for {
				select {
				case <-stop:
					return
				default:
					h := handles[id%numHandles]
					_ = h.Contains(addr)
					_ = h.Matcher()
				}
			}
		}(i)
	}

	// Writer repeatedly replaces file while releasers race watcher reloads.
	var releasersWG sync.WaitGroup
	releasersWG.Add(1)
	go func() {
		defer releasersWG.Done()
		for i := range numHandles {
			if i%2 == 0 {
				time.Sleep(8 * time.Millisecond)
			}
			handles[i].Release()
		}
	}()

	payloads := [][]byte{
		[]byte("10.0.0.0/24\n"),
		[]byte("10.0.1.0/24\n"),
		[]byte("bad-cidr\n"),
		[]byte("10.0.2.0/24\n"),
	}
	for i := range 15 {
		writeFileAtomic(t, path, payloads[i%len(payloads)])
		time.Sleep(5 * time.Millisecond)
	}

	releasersWG.Wait()
	close(stop)
	readersWG.Wait()
	reg.Close()

	reg.mu.Lock()
	assert.Empty(t, reg.backingCache)
	assert.Empty(t, reg.watched)
	reg.mu.Unlock()
}

func TestRegistry_LifecycleStartCloseAndNilSafety(t *testing.T) {
	// Nil and zero Handle safety.
	var nilHandle *Handle
	assert.False(t, nilHandle.Contains(netip.MustParseAddr("10.0.0.1")))
	assert.Nil(t, nilHandle.Matcher())
	unsub := nilHandle.SubscribeOnSwap(func() {})
	unsub()
	nilHandle.Release()

	var zeroHandle Handle
	assert.False(t, zeroHandle.Contains(netip.MustParseAddr("10.0.0.1")))
	assert.Nil(t, zeroHandle.Matcher())
	zeroHandle.SubscribeOnSwap(func() {})()
	zeroHandle.Release()

	reg := NewRegistry(nil)
	require.NotNil(t, reg.log)

	// Double Start is safe.
	reg.Start(t.Context())
	reg.Start(t.Context())

	// Double Close is safe.
	reg.Close()
	reg.Close()

	// Start after Close does not spawn a goroutine.
	reg.Start(t.Context())

	// Opening after Close returns an error.
	dir := t.TempDir()
	path := filepath.Join(dir, "closed.cidr")
	require.NoError(t, os.WriteFile(path, []byte("10.0.0.0/24\n"), 0o644))
	_, err := reg.OpenCIDR(path, 0, CIDRBounds{})
	require.Error(t, err)
	_, err = reg.OpenMMDB(path, 0, []string{"RU"}, MMDBOptions{})
	require.Error(t, err)
}
