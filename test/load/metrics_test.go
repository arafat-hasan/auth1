package main

import (
	"math"
	"strings"
	"testing"
)

const scrapeA = `# TYPE auth1_hash_queue_seconds histogram
auth1_hash_queue_seconds_bucket{le="0.1"} 10
auth1_hash_queue_seconds_bucket{le="0.5"} 10
auth1_hash_queue_seconds_bucket{le="+Inf"} 10
auth1_hash_queue_seconds_sum 0.5
auth1_hash_queue_seconds_count 10
# TYPE auth1_refresh_total counter
auth1_refresh_total{client="web",result="ok"} 5
auth1_refresh_total{client="web",result="grace"} 1
`

const scrapeB = `# TYPE auth1_hash_queue_seconds histogram
auth1_hash_queue_seconds_bucket{le="0.1"} 20
auth1_hash_queue_seconds_bucket{le="0.5"} 28
auth1_hash_queue_seconds_bucket{le="+Inf"} 30
auth1_hash_queue_seconds_sum 9.5
auth1_hash_queue_seconds_count 30
# TYPE auth1_refresh_total counter
auth1_refresh_total{client="web",result="ok"} 105
auth1_refresh_total{client="web",result="grace"} 1
auth1_refresh_total{client="web",result="reuse"} 2
`

func mustScrape(t *testing.T, text string) scrape {
	t.Helper()
	s, err := parseScrape(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestHistogram: what a run added to a histogram, over the replicas, and its quantiles as PromQL's
// histogram_quantile gives them.
func TestHistogram(t *testing.T) {
	t.Parallel()
	a, b := mustScrape(t, scrapeA), mustScrape(t, scrapeB)
	h := b.histogram("auth1_hash_queue_seconds").minus(a.histogram("auth1_hash_queue_seconds"))
	if h.Count != 20 || h.Sum != 9 {
		t.Fatalf("the run added %v values, sum %v; want 20 and 9", h.Count, h.Sum)
	}
	// 10 values up to 0.1, 8 up to 0.5, 2 above.
	for q, want := range map[float64]float64{0.25: 0.05, 0.5: 0.1, 0.7: 0.3, 0.9: 0.5, 0.99: 0.5} {
		if got := h.quantile(q); math.Abs(got-want) > 1e-9 {
			t.Errorf("quantile %v = %v, want %v", q, got, want)
		}
	}
	two := h.plus(h)
	if two.Count != 40 || math.Abs(two.quantile(0.7)-0.3) > 1e-9 {
		t.Errorf("two replicas: %+v", two)
	}
	// A replica that had no value before the run exposes no histogram then.
	if h := b.histogram("auth1_hash_queue_seconds").minus(a.histogram("auth1_db_pool_wait_seconds")); h.Count != 30 {
		t.Errorf("from nothing: %v values, want 30", h.Count)
	}
	if h := (histogram{}).plus(two); h.Count != 40 {
		t.Errorf("nothing and something: %v values, want 40", h.Count)
	}
	if q := (histogram{}).quantile(0.95); q != 0 {
		t.Errorf("the quantile of nothing = %v, want 0", q)
	}
}

// TestCounter: the series with the labels asked for are added up, and one that is not there is 0.
func TestCounter(t *testing.T) {
	t.Parallel()
	s := mustScrape(t, scrapeB)
	for _, tt := range []struct {
		name, label, value string
		want               float64
	}{
		{"auth1_refresh_total", "result", "ok", 105},
		{"auth1_refresh_total", "result", "reuse", 2},
		{"auth1_refresh_total", "", "", 108},
		{"auth1_refresh_total", "result", "invalid", 0},
		{"auth1_hash_rejected_total", "", "", 0},
	} {
		if got := s.counter(tt.name, tt.label, tt.value); got != tt.want {
			t.Errorf("%s{%s=%q} = %v, want %v", tt.name, tt.label, tt.value, got, tt.want)
		}
	}
}
