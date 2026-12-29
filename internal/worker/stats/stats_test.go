package stats_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/arafat-hasan/auth1/internal/worker/stats"
)

// TestRun: the age is read at once and at every interval; a failed read keeps the last value and is
// logged; Run returns nil when its context ends.
func TestRun(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		reader := sdkmetric.NewManualReader()
		g, err := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test").Float64Gauge("auth1_expired_flow_age_seconds")
		if err != nil {
			t.Fatal(err)
		}
		var (
			mu   sync.Mutex
			age  = 90 * time.Second
			fail error
			logs bytes.Buffer
		)
		s, err := stats.New(stats.Options{
			ExpiredFlow:    func(context.Context) (time.Duration, error) { mu.Lock(); defer mu.Unlock(); return age, fail },
			ExpiredFlowAge: g, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		set := func(a time.Duration, err error) { mu.Lock(); defer mu.Unlock(); age, fail = a, err }
		want := func(what string, v float64) {
			t.Helper()
			synctest.Wait()
			if got := value(t, reader); got != v {
				t.Errorf("%s: %v; want %v", what, got, v)
			}
		}
		want("at the start", 90)
		set(0, nil)
		time.Sleep(15 * time.Second)
		want("after an interval", 0)
		set(time.Hour, errors.New("down"))
		time.Sleep(15 * time.Second)
		want("a failed read", 0)
		if !strings.Contains(logs.String(), "read expired flows") {
			t.Errorf("logs %q", logs.String())
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
}

func value(t *testing.T, reader sdkmetric.Reader) float64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			return m.Data.(metricdata.Gauge[float64]).DataPoints[0].Value
		}
	}
	return -1
}

func TestNewRefuses(t *testing.T) {
	t.Parallel()
	if _, err := stats.New(stats.Options{}); err == nil {
		t.Error("New without a reader or a gauge = nil")
	}
}
