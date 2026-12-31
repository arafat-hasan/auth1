package stats_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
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
		meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
		g, err := meter.Float64Gauge("auth1_expired_flow_age_seconds")
		if err != nil {
			t.Fatal(err)
		}
		up, err := meter.Float64Gauge("auth1_dependency_up")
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
			Dependencies: func(context.Context) map[string]error {
				mu.Lock()
				defer mu.Unlock()
				return map[string]error{"postgres": fail, "redis": nil}
			},
			DependencyUp:   up,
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
		want := func(what string, age, postgres float64) {
			t.Helper()
			synctest.Wait()
			want := map[string]float64{"auth1_expired_flow_age_seconds": age,
				"auth1_dependency_up postgres": postgres, "auth1_dependency_up redis": 1}
			if got := values(t, reader); !maps.Equal(got, want) {
				t.Errorf("%s: %v; want %v", what, got, want)
			}
		}
		want("at the start", 90, 1)
		set(0, nil)
		time.Sleep(15 * time.Second)
		want("after an interval", 0, 1)
		set(time.Hour, errors.New("down"))
		time.Sleep(15 * time.Second)
		want("an outage", 0, 0)
		if !strings.Contains(logs.String(), "read expired flows") {
			t.Errorf("logs %q", logs.String())
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
}

// values returns the gauges' values by name and dependency.
func values(t *testing.T, reader sdkmetric.Reader) map[string]float64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			for _, dp := range m.Data.(metricdata.Gauge[float64]).DataPoints {
				key := m.Name
				if d, ok := dp.Attributes.Value("dependency"); ok {
					key += " " + d.AsString()
				}
				out[key] = dp.Value
			}
		}
	}
	return out
}

func TestNewRefuses(t *testing.T) {
	t.Parallel()
	if _, err := stats.New(stats.Options{}); err == nil {
		t.Error("New without a reader or a gauge = nil")
	}
}
