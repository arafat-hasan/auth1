package crypto

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// DefaultReloadInterval is how often a WatchedKeyring re-reads its file (TDD-08 §7: keyring sync,
// a 30 s poll).
const DefaultReloadInterval = 30 * time.Second

// WatchedKeyring is a keyring file that is re-read while the process runs (SDD D-18, TDD-08 §4).
// Current gives the last valid keyring loaded, through one atomic load, so a caller never sees a
// half-loaded keyring (R-1). The file is polled rather than watched for events, because mounted
// secrets change by a symlink swap that file events do not reliably report.
type WatchedKeyring struct {
	path       string
	otherState string
	logger     *slog.Logger
	interval   time.Duration
	gauge      metric.Float64Gauge // auth1_keyring_invalid; nil for none
	name       string              // the gauge's keyring label

	current atomic.Pointer[Keyring]

	// Run's state, touched only by its goroutine.
	seen    [sha256.Size]byte // the content last read, valid or not
	seenBad bool              // that content is invalid
	readErr string            // the last read error, logged once
}

// WatchOption configures a WatchedKeyring.
type WatchOption func(*WatchedKeyring)

// WithInterval sets how often the file is re-read (DefaultReloadInterval by default). A
// non-positive d is ignored.
func WithInterval(d time.Duration) WatchOption {
	return func(w *WatchedKeyring) {
		if d > 0 {
			w.interval = d
		}
	}
}

// WithInvalidGauge makes Run set g (auth1_keyring_invalid, TDD-08 §5.2), labelled with keyring: 0 when
// it starts, then at every poll 1 if the file cannot be read or is invalid, else 0. A nil g sets none.
func WithInvalidGauge(g metric.Float64Gauge, keyring string) WatchOption {
	return func(w *WatchedKeyring) { w.gauge, w.name = g, keyring }
}

// NewWatchedKeyring loads the keyring file at path (see ParseKeyring for otherState). A file that
// cannot be read or is invalid is an error, so the process refuses to start (TDD-08 §3.1). Call
// Run to follow changes to the file.
func NewWatchedKeyring(path, otherState string, logger *slog.Logger, opts ...WatchOption) (*WatchedKeyring, error) {
	w := &WatchedKeyring{path: path, otherState: otherState, logger: logger, interval: DefaultReloadInterval}
	for _, o := range opts {
		o(w)
	}
	data, err := os.ReadFile(path) //nolint:gosec // the path comes from the configuration
	if err != nil {
		return nil, fmt.Errorf("read keyring: %w", err)
	}
	defer clear(data)
	k, err := ParseKeyring(data, otherState)
	if err != nil {
		return nil, fmt.Errorf("keyring file %s: %w", path, err)
	}
	w.seen = sha256.Sum256(data)
	w.current.Store(k)
	return w, nil
}

// Current returns the keyring in use: the last valid one loaded.
func (w *WatchedKeyring) Current() *Keyring { return w.current.Load() }

// Run re-reads the file every interval until ctx ends, then returns nil. A changed file that is
// valid replaces the keyring; one that cannot be read or is invalid leaves the last valid keyring
// in use and is logged as an error, naming the file and the reason (never a key), once for each
// distinct content.
func (w *WatchedKeyring) Run(ctx context.Context) error {
	w.record(ctx, false) // the constructor refuses an invalid file
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			w.record(ctx, !w.reload(ctx))
		}
	}
}

// record sets the gauge, if there is one.
func (w *WatchedKeyring) record(ctx context.Context, invalid bool) {
	if w.gauge == nil {
		return
	}
	v := 0.0
	if invalid {
		v = 1
	}
	w.gauge.Record(ctx, v, metric.WithAttributes(attribute.String("keyring", w.name)))
}

// reload reads the file once and swaps the keyring if the content changed and is valid. It reports
// whether the file was read and is valid, also when its content has not changed.
func (w *WatchedKeyring) reload(ctx context.Context) bool {
	data, err := os.ReadFile(w.path)
	if err != nil {
		if msg := err.Error(); msg != w.readErr {
			w.readErr = msg
			w.logger.LogAttrs(ctx, slog.LevelError, "keyring reload failed",
				slog.String("file", w.path), slog.String("error", msg))
		}
		return false
	}
	defer clear(data)
	w.readErr = ""
	sum := sha256.Sum256(data)
	if sum == w.seen {
		return !w.seenBad
	}
	k, err := ParseKeyring(data, w.otherState)
	w.seen, w.seenBad = sum, err != nil
	if err != nil {
		w.logger.LogAttrs(ctx, slog.LevelError, "keyring reload failed",
			slog.String("file", w.path), slog.String("error", err.Error()))
		return false
	}
	w.current.Store(k)
	w.logger.LogAttrs(ctx, slog.LevelInfo, "keyring reloaded",
		slog.String("file", w.path), slog.Any("keyring", k))
	return true
}
