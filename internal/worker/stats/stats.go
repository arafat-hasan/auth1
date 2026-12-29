package stats

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/metric"
)

const (
	// defaultInterval is how often the gauges are read (TDD-08 §5.2).
	defaultInterval = 15 * time.Second
	// readTimeout bounds one read, so that a hanging database does not stop the reads after it.
	readTimeout = 10 * time.Second
)

// Options are the reads of a Stats and the gauges they set.
type Options struct {
	// ExpiredFlow returns how long ago the oldest flow still open expired, 0 without one, for
	// ExpiredFlowAge, which is auth1_expired_flow_age_seconds.
	ExpiredFlow    func(ctx context.Context) (time.Duration, error)
	ExpiredFlowAge metric.Float64Gauge
	Interval       time.Duration // 0 for 15 s
	Logger         *slog.Logger  // nil for slog.Default()
}

// Stats sets the gauges.
type Stats struct{ o Options }

// New returns a Stats. It refuses a missing read or gauge.
func New(o Options) (*Stats, error) {
	if o.ExpiredFlow == nil || o.ExpiredFlowAge == nil {
		return nil, errors.New("stats: a read or a gauge is missing")
	}
	if o.Interval <= 0 {
		o.Interval = defaultInterval
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Stats{o: o}, nil
}

// Run reads at once and then every interval until ctx ends, and returns nil. A failed read is logged
// and keeps the gauge's last value.
func (s *Stats) Run(ctx context.Context) error {
	t := time.NewTicker(s.o.Interval)
	defer t.Stop()
	for {
		s.read(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (s *Stats) read(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	age, err := s.o.ExpiredFlow(rctx)
	if err != nil {
		if ctx.Err() == nil {
			s.o.Logger.ErrorContext(ctx, "read expired flows", slog.Any("error", err))
		}
		return
	}
	s.o.ExpiredFlowAge.Record(ctx, age.Seconds())
}
