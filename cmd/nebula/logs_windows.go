package main

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"github.com/slackhq/nebula/logging"
)

// newPlatformLogger returns a *slog.Logger that routes every log record
// through the Windows service logger so records end up in the Windows
// Event Log.
func newPlatformLogger() *slog.Logger {
	w := &eventLogWriter{}
	return slog.New(&severityTag{Handler: logging.NewHandler(w), w: w})
}

type eventLogWriter struct {
	mu    sync.Mutex
	level slog.Level
}

func (w *eventLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\n")
	switch {
	case w.level >= slog.LevelError:
		return len(p), serviceLogger.Error(line)
	case w.level >= slog.LevelWarn:
		return len(p), serviceLogger.Warning(line)
	default:
		return len(p), serviceLogger.Info(line)
	}
}

type severityTag struct {
	*logging.Handler
	w *eventLogWriter
}

func (s *severityTag) Handle(ctx context.Context, r slog.Record) error {
	s.w.mu.Lock()
	defer s.w.mu.Unlock()
	s.w.level = r.Level
	return s.Handler.Handle(ctx, r)
}

func (s *severityTag) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return s
	}
	return &severityTag{Handler: s.Handler.WithAttrs(attrs).(*logging.Handler), w: s.w}
}

func (s *severityTag) WithGroup(name string) slog.Handler {
	if name == "" {
		return s
	}
	return &severityTag{Handler: s.Handler.WithGroup(name).(*logging.Handler), w: s.w}
}
