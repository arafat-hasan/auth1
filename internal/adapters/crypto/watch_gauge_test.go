package crypto_test

import (
	"context"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
)

// recorded returns the values of auth1_keyring_invalid by keyring, of the series recorded since the
// last call: the reader has delta temporality.
func recorded(t *testing.T, reader sdkmetric.Reader) map[string]float64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			for _, dp := range m.Data.(metricdata.Gauge[float64]).DataPoints {
				v, _ := dp.Attributes.Value(attribute.Key("keyring"))
				out[v.AsString()] = dp.Value
			}
		}
	}
	return out
}

// TestWatchedKeyringInvalidGauge (TDD-08 §5.2): the gauge is 0 from the start, is recorded at every
// poll, also of content that has not changed, and is 1 exactly while the last read failed or found
// the file invalid.
func TestWatchedKeyringInvalidGauge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		reader := sdkmetric.NewManualReader(sdkmetric.WithTemporalitySelector(
			func(sdkmetric.InstrumentKind) metricdata.Temporality { return metricdata.DeltaTemporality }))
		gauge, err := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test").Float64Gauge("auth1_keyring_invalid")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "keyring.yaml")
		good, bad := keyringYAML(entry{1, 1, "active"}), []byte("keys: [\n")
		writeAtomic(t, path, good)
		w, err := crypto.NewWatchedKeyring(path, crypto.StateDecrypt, slog.New(slog.DiscardHandler), crypto.WithInvalidGauge(gauge, "fields"))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { _ = w.Run(ctx) }()
		want := func(what string, v float64) {
			t.Helper()
			synctest.Wait()
			if got := recorded(t, reader); !maps.Equal(got, map[string]float64{"fields": v}) {
				t.Errorf("%s: recorded %v; want fields = %v", what, got, v)
			}
		}
		// polls checks two polls: the first sees the change, the second the same content again.
		polls := func(what string, v float64) {
			t.Helper()
			time.Sleep(crypto.DefaultReloadInterval)
			want(what, v)
			time.Sleep(crypto.DefaultReloadInterval)
			want(what+", polled again", v)
		}
		remove := func() {
			t.Helper()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}

		want("before the first poll", 0)
		polls("unchanged", 0)
		writeAtomic(t, path, bad)
		polls("invalid", 1)
		writeAtomic(t, path, good)
		polls("the previous content restored", 0)
		remove()
		polls("missing", 1)
		writeAtomic(t, path, good)
		polls("back with the content read last", 0)
		writeAtomic(t, path, bad)
		polls("invalid again", 1)
		remove()
		polls("missing after invalid", 1)
		writeAtomic(t, path, bad)
		polls("back with the invalid content read last", 1)
		writeAtomic(t, path, keyringYAML(entry{1, 1, "decrypt"}, entry{2, 50, "active"}))
		polls("new valid content", 0)
	})
}
