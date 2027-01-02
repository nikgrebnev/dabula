package routetable

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
)

var errRegistryClosed = errors.New("routetable registry is closed")

type backingKind uint8

const (
	kindCIDR backingKind = iota + 1
	kindMixedCIDR
	kindMMDB
)

type backingKey struct {
	kind            backingKind
	cleanPath       string
	size            int64
	modTimeUnixNano int64
	verify          bool
	maxBytes        int64
	maxNetworks     int
}

func (k backingKey) sfKey() string {
	return fmt.Sprintf("%d|%s|%d|%d|%t|%d|%d",
		k.kind, k.cleanPath, k.size, k.modTimeUnixNano, k.verify, k.maxBytes, k.maxNetworks)
}

type backingEntry struct {
	key      backingKey
	info     os.FileInfo
	cidr     *CIDRMatcher
	mmdb     *MMDBReader
	refCount int
}

type swapSubscriber struct {
	id uint64
	fn func()
}

// Handle references a loaded route table matcher and supports lock-free lookups,
// hot-reload subscriptions, and reference-counted backing release.
type Handle struct {
	reg       *Registry
	current   atomic.Pointer[Matcher]
	kind      backingKind
	path      string
	bounds    CIDRBounds
	countries []string
	opts      MMDBOptions

	// Protected by reg.mu:
	released      bool
	backing       *backingEntry
	lastInfo      os.FileInfo
	watchInterval time.Duration
	nextCheck     time.Time
	nextSubID     uint64
	subscribers   []swapSubscriber
}

// Contains reports whether addr matches the current route table.
// It is lock-free and safe to call on a nil or uninitialized Handle.
func (h *Handle) Contains(addr netip.Addr) bool {
	if h == nil {
		return false
	}
	p := h.current.Load()
	if p == nil || *p == nil {
		return false
	}
	return (*p).Contains(addr)
}

// Matcher returns the current underlying Matcher, or nil if unset.
// It is lock-free and safe to call on a nil Handle.
func (h *Handle) Matcher() Matcher {
	if h == nil {
		return nil
	}
	p := h.current.Load()
	if p == nil {
		return nil
	}
	return *p
}

// SubscribeOnSwap registers a callback invoked after hot-reload swaps the matcher.
// Callbacks run outside registry locks. Nil functions are ignored.
// The returned unsubscribe function is idempotent.
func (h *Handle) SubscribeOnSwap(fn func()) (unsubscribe func()) {
	if h == nil || fn == nil || h.reg == nil {
		return func() {}
	}

	r := h.reg
	r.mu.Lock()
	if h.released {
		r.mu.Unlock()
		return func() {}
	}
	id := h.nextSubID
	h.nextSubID++
	h.subscribers = append(h.subscribers, swapSubscriber{id: id, fn: fn})
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			for i, sub := range h.subscribers {
				if sub.id == id {
					h.subscribers = slices.Delete(h.subscribers, i, i+1)
					break
				}
			}
			r.mu.Unlock()
		})
	}
}

// Release marks the handle released, removes it from hot-reload watching,
// and decrements the backing cache reference count. It is idempotent.
func (h *Handle) Release() {
	if h == nil || h.reg == nil {
		return
	}

	r := h.reg
	r.mu.Lock()
	if h.released {
		r.mu.Unlock()
		return
	}
	h.released = true
	h.subscribers = nil
	delete(r.watched, h)
	if h.backing != nil {
		r.detachBackingLocked(h.backing)
		h.backing = nil
	}
	r.mu.Unlock()
}

func (h *Handle) copySubscribersLocked() []func() {
	if len(h.subscribers) == 0 {
		return nil
	}
	out := make([]func(), len(h.subscribers))
	for i, sub := range h.subscribers {
		out[i] = sub.fn
	}
	return out
}

// Registry manages cached CIDR and MMDB route tables, coalesced loads,
// and optional periodic hot-reloading.
type Registry struct {
	log    *slog.Logger
	sf     singleflight.Group
	wakeCh chan struct{}
	wg     sync.WaitGroup

	mu           sync.Mutex
	backingCache map[backingKey][]*backingEntry
	watched      map[*Handle]struct{}
	started      bool
	closed       bool
	watchCancel  context.CancelFunc
}

// NewRegistry creates a route table Registry using l (or slog.Default() if nil).
func NewRegistry(l *slog.Logger) *Registry {
	if l == nil {
		l = slog.Default()
	}
	return &Registry{
		log:          l,
		wakeCh:       make(chan struct{}, 1),
		backingCache: make(map[backingKey][]*backingEntry),
		watched:      make(map[*Handle]struct{}),
	}
}

// OpenCIDR loads (or reuses cached) CIDR list at path, validates bounds,
// and returns a Handle. If watchInterval > 0, the file is watched for reloads.
func (r *Registry) OpenCIDR(path string, watchInterval time.Duration, bounds CIDRBounds) (*Handle, error) {
	return r.openCIDRWithKind(kindCIDR, path, watchInterval, bounds)
}

// OpenMixedCIDR loads (or reuses cached) mixed domain+IP/CIDR list at path,
// skipping domain lines, validates bounds, and returns a Handle.
func (r *Registry) OpenMixedCIDR(path string, watchInterval time.Duration, bounds CIDRBounds) (*Handle, error) {
	return r.openCIDRWithKind(kindMixedCIDR, path, watchInterval, bounds)
}

func (r *Registry) openCIDRWithKind(kind backingKind, path string, watchInterval time.Duration, bounds CIDRBounds) (*Handle, error) {
	if r == nil {
		return nil, errors.New("nil Registry")
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errRegistryClosed
	}
	r.mu.Unlock()

	cleanPath := filepath.Clean(path)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", cleanPath)
	}

	key := cidrBackingKey(kind, cleanPath, info)
	cidrMatcher, err := r.loadCIDRBacking(kind, cleanPath, info, key)
	if err != nil {
		return nil, err
	}

	if err := cidrMatcher.ValidateBounds(bounds); err != nil {
		return nil, err
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errRegistryClosed
	}
	if existing := r.findBackingLocked(key, info); existing != nil && existing.cidr != cidrMatcher {
		cidrMatcher = existing.cidr
		r.mu.Unlock()
		if err := cidrMatcher.ValidateBounds(bounds); err != nil {
			return nil, err
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return nil, errRegistryClosed
		}
	}
	entry := r.attachBackingLocked(key, info, cidrMatcher, nil)
	var m Matcher = cidrMatcher
	h := r.newHandleLocked(kind, cleanPath, watchInterval, bounds, nil, MMDBOptions{}, info, entry, m)
	r.mu.Unlock()

	if watchInterval > 0 {
		r.wake()
	}
	return h, nil
}

// OpenMMDB loads (or reuses cached) MMDB at path, builds a policy-specific
// matcher for countries, and returns a Handle. If watchInterval > 0, the file is watched for reloads.
func (r *Registry) OpenMMDB(path string, watchInterval time.Duration, countries []string, opts MMDBOptions) (*Handle, error) {
	if r == nil {
		return nil, errors.New("nil Registry")
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errRegistryClosed
	}
	r.mu.Unlock()

	if _, err := normalizeCountries(countries); err != nil {
		return nil, err
	}

	cleanPath := filepath.Clean(path)
	normOpts := normalizeMMDBOptions(opts)

	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", cleanPath)
	}

	key := mmdbBackingKey(cleanPath, info, normOpts)
	reader, err := r.loadMMDBBacking(cleanPath, info, key, normOpts)
	if err != nil {
		return nil, err
	}

	mmdbMatcher, err := NewMMDBMatcher(reader, countries)
	if err != nil {
		return nil, err
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errRegistryClosed
	}
	if existing := r.findBackingLocked(key, info); existing != nil && existing.mmdb != reader {
		reader = existing.mmdb
		r.mu.Unlock()
		mmdbMatcher, err = NewMMDBMatcher(reader, countries)
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return nil, errRegistryClosed
		}
	}
	entry := r.attachBackingLocked(key, info, nil, reader)
	var m Matcher = mmdbMatcher
	h := r.newHandleLocked(kindMMDB, cleanPath, watchInterval, CIDRBounds{}, slices.Clone(countries), normOpts, info, entry, m)
	r.mu.Unlock()

	if watchInterval > 0 {
		r.wake()
	}
	return h, nil
}

// Start launches the background watcher goroutine once if the registry
// has not already been started or closed.
func (r *Registry) Start(ctx context.Context) {
	if r == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	r.mu.Lock()
	if r.started || r.closed {
		r.mu.Unlock()
		return
	}
	r.started = true
	watchCtx, cancel := context.WithCancel(ctx)
	r.watchCancel = cancel
	r.wg.Add(1)
	r.mu.Unlock()

	go r.watchLoop(watchCtx)
}

// Close marks the registry closed, cancels the watcher loop, and waits for it to exit.
// Close is idempotent.
func (r *Registry) Close() {
	if r == nil {
		return
	}

	r.mu.Lock()
	r.closed = true
	cancel := r.watchCancel
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	r.wg.Wait()
}

func cidrBackingKey(kind backingKind, cleanPath string, info os.FileInfo) backingKey {
	return backingKey{
		kind:            kind,
		cleanPath:       cleanPath,
		size:            info.Size(),
		modTimeUnixNano: info.ModTime().UnixNano(),
	}
}

func mmdbBackingKey(cleanPath string, info os.FileInfo, opts MMDBOptions) backingKey {
	return backingKey{
		kind:            kindMMDB,
		cleanPath:       cleanPath,
		size:            info.Size(),
		modTimeUnixNano: info.ModTime().UnixNano(),
		verify:          opts.Verify,
		maxBytes:        opts.MaxBytes,
		maxNetworks:     opts.MaxNetworks,
	}
}

func (r *Registry) loadCIDRBacking(kind backingKind, cleanPath string, info os.FileInfo, key backingKey) (*CIDRMatcher, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errRegistryClosed
	}
	if entry := r.findBackingLocked(key, info); entry != nil {
		cidr := entry.cidr
		r.mu.Unlock()
		return cidr, nil
	}
	r.mu.Unlock()

	v, err, _ := r.sf.Do(key.sfKey(), func() (any, error) {
		if kind == kindMixedCIDR {
			return LoadMixedCIDR(cleanPath, 0, CIDRBounds{})
		}
		return LoadCIDR(cleanPath, 0, CIDRBounds{})
	})
	if err != nil {
		return nil, err
	}
	return v.(*CIDRMatcher), nil
}

func (r *Registry) loadMMDBBacking(cleanPath string, info os.FileInfo, key backingKey, opts MMDBOptions) (*MMDBReader, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errRegistryClosed
	}
	if entry := r.findBackingLocked(key, info); entry != nil {
		reader := entry.mmdb
		r.mu.Unlock()
		return reader, nil
	}
	r.mu.Unlock()

	v, err, _ := r.sf.Do(key.sfKey(), func() (any, error) {
		return OpenMMDB(cleanPath, opts)
	})
	if err != nil {
		return nil, err
	}
	return v.(*MMDBReader), nil
}

func (r *Registry) findBackingLocked(key backingKey, info os.FileInfo) *backingEntry {
	for _, entry := range r.backingCache[key] {
		if os.SameFile(info, entry.info) {
			return entry
		}
	}
	return nil
}

func (r *Registry) attachBackingLocked(key backingKey, info os.FileInfo, cidr *CIDRMatcher, mmdb *MMDBReader) *backingEntry {
	if entry := r.findBackingLocked(key, info); entry != nil {
		entry.refCount++
		return entry
	}
	entry := &backingEntry{
		key:      key,
		info:     info,
		cidr:     cidr,
		mmdb:     mmdb,
		refCount: 1,
	}
	r.backingCache[key] = append(r.backingCache[key], entry)
	return entry
}

func (r *Registry) detachBackingLocked(entry *backingEntry) {
	if entry == nil {
		return
	}
	entry.refCount--
	if entry.refCount > 0 {
		return
	}
	entries := r.backingCache[entry.key]
	for i, e := range entries {
		if e == entry {
			entries = slices.Delete(entries, i, i+1)
			break
		}
	}
	if len(entries) == 0 {
		delete(r.backingCache, entry.key)
	} else {
		r.backingCache[entry.key] = entries
	}
}

func (r *Registry) newHandleLocked(
	kind backingKind,
	cleanPath string,
	watchInterval time.Duration,
	bounds CIDRBounds,
	countries []string,
	opts MMDBOptions,
	info os.FileInfo,
	entry *backingEntry,
	m Matcher,
) *Handle {
	h := &Handle{
		reg:           r,
		kind:          kind,
		path:          cleanPath,
		bounds:        bounds,
		countries:     countries,
		opts:          opts,
		backing:       entry,
		lastInfo:      info,
		watchInterval: watchInterval,
	}
	h.current.Store(&m)
	if watchInterval > 0 {
		h.nextCheck = time.Now().Add(watchInterval)
		r.watched[h] = struct{}{}
	}
	return h
}

func (r *Registry) wake() {
	select {
	case r.wakeCh <- struct{}{}:
	default:
	}
}

type reloadTask struct {
	h         *Handle
	kind      backingKind
	path      string
	lastInfo  os.FileInfo
	bounds    CIDRBounds
	countries []string
	opts      MMDBOptions
}

func (r *Registry) watchLoop(ctx context.Context) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
		r.wg.Done()
	}()

	for {
		if ctx.Err() != nil {
			return
		}

		due := r.collectDueTasks(time.Now())
		for _, task := range due {
			if ctx.Err() != nil {
				return
			}
			r.reloadHandle(ctx, task)
		}

		nextCheck, hasWatched := r.nextWatchTime()
		if !hasWatched {
			if timer != nil {
				timer.Stop()
			}
			select {
			case <-ctx.Done():
				return
			case <-r.wakeCh:
				continue
			}
		}

		wait := max(time.Until(nextCheck), 0)
		if timer == nil {
			timer = time.NewTimer(wait)
		} else {
			timer.Reset(wait)
		}

		select {
		case <-ctx.Done():
			return
		case <-r.wakeCh:
		case <-timer.C:
		}
	}
}

func (r *Registry) collectDueTasks(now time.Time) []reloadTask {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return nil
	}

	var due []reloadTask
	for h := range r.watched {
		if h.released {
			continue
		}
		if !now.Before(h.nextCheck) {
			h.nextCheck = now.Add(h.watchInterval)
			due = append(due, reloadTask{
				h:         h,
				kind:      h.kind,
				path:      h.path,
				lastInfo:  h.lastInfo,
				bounds:    h.bounds,
				countries: h.countries,
				opts:      h.opts,
			})
		}
	}
	return due
}

func (r *Registry) nextWatchTime() (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return time.Time{}, false
	}

	var earliest time.Time
	hasWatched := false
	for h := range r.watched {
		if h.released {
			continue
		}
		if !hasWatched || h.nextCheck.Before(earliest) {
			earliest = h.nextCheck
			hasWatched = true
		}
	}
	return earliest, hasWatched
}

func fileChanged(info, last os.FileInfo) bool {
	if last == nil {
		return true
	}
	return info.Size() != last.Size() || !info.ModTime().Equal(last.ModTime()) || !os.SameFile(info, last)
}

func (r *Registry) reloadHandle(ctx context.Context, task reloadTask) {
	if ctx.Err() != nil {
		return
	}

	info, err := os.Stat(task.path)
	if err != nil {
		r.log.Warn("routetable reload failed", "path", task.path, "err", err)
		return
	}
	if !info.Mode().IsRegular() {
		r.log.Warn("routetable reload failed", "path", task.path, "err", fmt.Errorf("not a regular file: %s", task.path))
		return
	}

	if !fileChanged(info, task.lastInfo) {
		return
	}

	var (
		key        backingKey
		newCIDR    *CIDRMatcher
		newReader  *MMDBReader
		newMatcher Matcher
	)

	switch task.kind {
	case kindCIDR, kindMixedCIDR:
		key = cidrBackingKey(task.kind, task.path, info)
		newCIDR, err = r.loadCIDRBacking(task.kind, task.path, info, key)
		if err != nil {
			r.log.Warn("routetable reload failed", "path", task.path, "err", err)
			return
		}
		if err := newCIDR.ValidateBounds(task.bounds); err != nil {
			r.log.Warn("routetable reload failed", "path", task.path, "err", err)
			return
		}
		newMatcher = newCIDR
	case kindMMDB:
		key = mmdbBackingKey(task.path, info, task.opts)
		newReader, err = r.loadMMDBBacking(task.path, info, key, task.opts)
		if err != nil {
			r.log.Warn("routetable reload failed", "path", task.path, "err", err)
			return
		}
		mmdbMatcher, err := NewMMDBMatcher(newReader, task.countries)
		if err != nil {
			r.log.Warn("routetable reload failed", "path", task.path, "err", err)
			return
		}
		newMatcher = mmdbMatcher
	default:
		return
	}

	r.mu.Lock()
	if task.h.released || r.closed {
		r.mu.Unlock()
		return
	}
	if existing := r.findBackingLocked(key, info); existing != nil {
		switch task.kind {
		case kindCIDR, kindMixedCIDR:
			if existing.cidr != newCIDR {
				newCIDR = existing.cidr
				r.mu.Unlock()
				if err := newCIDR.ValidateBounds(task.bounds); err != nil {
					r.log.Warn("routetable reload failed", "path", task.path, "err", err)
					return
				}
				newMatcher = newCIDR
				r.mu.Lock()
				if task.h.released || r.closed {
					r.mu.Unlock()
					return
				}
			}
		case kindMMDB:
			if existing.mmdb != newReader {
				newReader = existing.mmdb
				r.mu.Unlock()
				mmdbMatcher, err := NewMMDBMatcher(newReader, task.countries)
				if err != nil {
					r.log.Warn("routetable reload failed", "path", task.path, "err", err)
					return
				}
				newMatcher = mmdbMatcher
				r.mu.Lock()
				if task.h.released || r.closed {
					r.mu.Unlock()
					return
				}
			}
		}
	}
	newBacking := r.attachBackingLocked(key, info, newCIDR, newReader)
	oldBacking := task.h.backing
	task.h.backing = newBacking
	task.h.lastInfo = info
	if oldBacking != nil {
		r.detachBackingLocked(oldBacking)
	}
	task.h.current.Store(&newMatcher)
	callbacks := task.h.copySubscribersLocked()
	r.mu.Unlock()

	for _, fn := range callbacks {
		fn()
	}
}
