package logging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandlerRingBufferAndDerivedLoggers(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf)
	h, ok := l.Handler().(*Handler)
	require.True(t, ok)

	// Child handlers created via WithAttrs / WithGroup must share the ring buffer.
	child := l.With("subsystem", "panel", "id", 7)
	grouped := child.WithGroup("req").With("method", "GET")

	h.SetLevel(slog.LevelDebug)
	l.Debug("debug-msg", "k", "v1")
	child.Info("info-msg", "count", 3)
	grouped.Warn("warn-msg", "status", 429)
	l.Error("err-msg", "code", "E1")

	entries, lastSeq := Entries(l, 0, 0, "")
	require.Equal(t, uint64(4), lastSeq)
	require.Len(t, entries, 4)

	assert.Equal(t, uint64(1), entries[0].Seq)
	assert.Equal(t, "debug", entries[0].Level)
	assert.Equal(t, "debug-msg", entries[0].Message)
	assert.Equal(t, "v1", entries[0].Attrs["k"])
	assert.NotEmpty(t, entries[0].Time)

	assert.Equal(t, uint64(2), entries[1].Seq)
	assert.Equal(t, "info", entries[1].Level)
	assert.Equal(t, "panel", entries[1].Attrs["subsystem"])
	assert.Equal(t, "7", entries[1].Attrs["id"])
	assert.Equal(t, "3", entries[1].Attrs["count"])

	assert.Equal(t, uint64(3), entries[2].Seq)
	assert.Equal(t, "warn", entries[2].Level)
	assert.Equal(t, "panel", entries[2].Attrs["subsystem"])
	assert.Equal(t, "GET", entries[2].Attrs["req.method"])
	assert.Equal(t, "429", entries[2].Attrs["req.status"])

	// Reading through a derived logger sees the exact same shared ring.
	childEntries, childLast := Entries(grouped, 2, 10, "")
	assert.Equal(t, uint64(4), childLast)
	require.Len(t, childEntries, 2)
	assert.Equal(t, uint64(3), childEntries[0].Seq)
	assert.Equal(t, uint64(4), childEntries[1].Seq)

	// Level filtering.
	warnPlus, warnLast := h.Entries(0, 10, "warn")
	assert.Equal(t, uint64(4), warnLast)
	require.Len(t, warnPlus, 2)
	assert.Equal(t, "warn", warnPlus[0].Level)
	assert.Equal(t, "error", warnPlus[1].Level)

	// Preserve existing format / timestamp toggle behavior.
	require.NoError(t, h.SetFormat("json"))
	assert.Equal(t, "json", h.GetFormat())
	h.SetDisableTimestamp(true)
	buf.Reset()
	l.Info("json-no-ts", "ok", true)
	var rec map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &rec))
	_, hasTime := rec["time"]
	assert.False(t, hasTime, "disable_timestamp must suppress time in emitted output")
	assert.Equal(t, "json-no-ts", rec["msg"])

	// Ring entry still carries a populated timestamp even when output timestamp is disabled.
	latest, seq := Entries(l, 4, 10, "")
	require.Equal(t, uint64(5), seq)
	require.Len(t, latest, 1)
	assert.NotEmpty(t, latest[0].Time)

	// Foreign / nil loggers degrade gracefully.
	foreign, fSeq := Entries(slog.New(slog.DiscardHandler), 0, 10, "")
	assert.Empty(t, foreign)
	assert.Equal(t, uint64(0), fSeq)
	nilEntries, nilSeq := Entries(nil, 0, 10, "")
	assert.Empty(t, nilEntries)
	assert.Equal(t, uint64(0), nilSeq)
}

func TestHandlerRingBufferWrapAndPagination(t *testing.T) {
	l := NewLogger(io.Discard)
	total := DefaultRingCapacity + 120
	for i := 1; i <= total; i++ {
		l.Info(fmt.Sprintf("msg-%d", i), "n", i)
	}

	// Bounded to DefaultRingCapacity (512) latest entries.
	all, lastSeq := Entries(l, 0, 0, "")
	assert.Equal(t, uint64(total), lastSeq)
	require.Len(t, all, DefaultRingCapacity)
	assert.Equal(t, uint64(total-DefaultRingCapacity+1), all[0].Seq)
	assert.Equal(t, uint64(total), all[len(all)-1].Seq)

	// since=0 with limit returns the most recent `limit` entries.
	tail, tailSeq := Entries(l, 0, 50, "")
	assert.Equal(t, uint64(total), tailSeq)
	require.Len(t, tail, 50)
	assert.Equal(t, uint64(total-49), tail[0].Seq)
	assert.Equal(t, uint64(total), tail[49].Seq)

	// since>0 with limit paginates forward without skipping entries.
	start := uint64(total - 100)
	page1, cursor1 := Entries(l, start, 30, "")
	require.Len(t, page1, 30)
	assert.Equal(t, start+1, page1[0].Seq)
	assert.Equal(t, start+30, cursor1)

	page2, cursor2 := Entries(l, cursor1, 100, "")
	require.Len(t, page2, 70)
	assert.Equal(t, start+31, page2[0].Seq)
	assert.Equal(t, uint64(total), cursor2)
}

func TestHandlerRingBufferConcurrentRace(t *testing.T) {
	l := NewLogger(io.Discard)
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		sub := l.With("worker", g)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				sub.Info("tick", "i", i)
				if i%10 == 0 {
					_, _ = Entries(sub, 0, 50, "info")
				}
			}
		}()
	}
	wg.Wait()

	entries, lastSeq := Entries(l, 0, 0, "")
	assert.Equal(t, uint64(1200), lastSeq)
	assert.Len(t, entries, DefaultRingCapacity)
}
