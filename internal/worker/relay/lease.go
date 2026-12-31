package relay

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel/metric"

	"github.com/arafat-hasan/auth1/internal/app"
)

// queryTimeout bounds a claim and a read of the gauges, which share the loop: a database that stops
// answering must not stop either for good. A claim it cuts off after the commit is made again when the
// lease ends.
const queryTimeout = 10 * time.Second

// leaseLoop is the claim loop both relays share: claim rows as leases for the idle workers, hand
// each to a worker, and claim again when one finishes, when woken, or at the poll interval
// (TDD-06 §3.1, §3.2). The relay supplies what a claim and a row's work are.
type leaseLoop struct {
	// what names the rows in log lines: "events", "deliveries".
	what    string
	workers int
	batch   int
	poll    time.Duration
	stats   time.Duration
	wake    <-chan struct{}
	// ready reports whether claiming may go on; nil: always.
	ready func() bool
	// claim leases up to n rows and returns the work for each, run on a worker of its own, and how
	// many rows it locked: fewer than n means no other row is due. The work outlives ctx.
	claim func(ctx context.Context, n int) (work []func(), locked int, err error)
	// record refreshes the backlog gauges.
	record func(ctx context.Context)
	logger *slog.Logger

	// claimFailing is set while claims fail, so an outage is logged once, not at every poll. Only
	// run's goroutine reads and writes it.
	claimFailing bool
}

// run claims until ctx ends, then returns nil once the work in flight has finished.
func (l *leaseLoop) run(ctx context.Context) error {
	busy := make(chan struct{}, l.workers) // one token per row in flight
	freed := make(chan struct{}, 1)        // a worker finished: claim again
	var wg sync.WaitGroup
	defer wg.Wait()

	poll := time.NewTicker(l.poll)
	defer poll.Stop()
	stats := time.NewTicker(l.stats)
	defer stats.Stop()
	l.recordBounded(ctx)

	for {
		l.fill(ctx, busy, freed, &wg)
		select {
		case <-ctx.Done():
			return nil
		case <-l.wake:
		case <-poll.C:
		case <-freed:
		case <-stats.C:
			l.recordBounded(ctx)
		}
	}
}

func (l *leaseLoop) recordBounded(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	l.record(rctx)
}

// fill claims rows for the idle workers and starts the work of each, until a claim comes back
// short or every worker is busy.
func (l *leaseLoop) fill(ctx context.Context, busy chan struct{}, freed chan struct{}, wg *sync.WaitGroup) {
	for ctx.Err() == nil && (l.ready == nil || l.ready()) {
		n := min(cap(busy)-len(busy), l.batch)
		if n == 0 {
			return
		}
		cctx, cancel := context.WithTimeout(ctx, queryTimeout)
		work, locked, err := l.claim(cctx, n)
		cancel()
		if err != nil {
			if ctx.Err() == nil && !l.claimFailing {
				l.claimFailing = true
				l.logger.Error("claim "+l.what, slog.Any("error", err))
			}
			return
		}
		if l.claimFailing {
			l.claimFailing = false
			l.logger.Info("claim " + l.what + " recovered")
		}
		for _, w := range work {
			busy <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				w()
				<-busy
				select {
				case freed <- struct{}{}:
				default:
				}
			}()
		}
		// A claim that locked fewer rows than asked found no more due. One that locked as many may
		// have finished them all in the claim, with more due behind them: claim again.
		if locked < n {
			return
		}
	}
}

// logOutcome logs an outcome write that failed. A lost claim is expected (another relay took the
// row when the lease ended); any other failure leaves the row leased, to be claimed again when
// the lease ends.
func logOutcome(logger *slog.Logger, what, row string, err error) {
	switch {
	case errors.Is(err, app.ErrClaimLost):
		logger.Info(what+" claim lost before its outcome was recorded", slog.String("row", row))
	case err != nil:
		logger.Error("record "+what+" outcome", slog.String("row", row), slog.Any("error", err))
	}
}

// recordStats refreshes the backlog gauges from read. A failure is logged and the gauges keep
// their values.
func recordStats(ctx context.Context, read func(context.Context) (app.OutboxStats, error),
	age, parked metric.Float64Gauge, labels metric.RecordOption, logger *slog.Logger, what string,
) {
	st, err := read(ctx)
	if err != nil {
		if !errors.Is(ctx.Err(), context.Canceled) {
			logger.Error("read "+what+" backlog", slog.Any("error", err))
		}
		return
	}
	age.Record(ctx, st.OldestAge.Seconds(), labels)
	parked.Record(ctx, float64(st.Parked), labels)
}

// maxLastError bounds last_error: a failure can carry an adapter's or the broker's reason text.
const maxLastError = 512

// lastError cuts s to maxLastError bytes on a rune boundary.
func lastError(s string) string {
	if len(s) <= maxLastError {
		return s
	}
	cut := maxLastError
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
