package main

import (
	"encoding/json"
	"testing"
	"time"
)

// TestUsage: the means come from the two readings around the run, the peaks from the samples in it. Files
// that the kernel can drop are no memory of the container's, as for the kubelet.
func TestUsage(t *testing.T) {
	t.Parallel()
	read := func(text string) stats {
		t.Helper()
		var s stats
		if err := json.Unmarshal([]byte(text), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	sample := func(at, cpu, periods, throttled, memory string) stats {
		return read(`{"read":"2027-01-01T00:00:` + at + `Z","cpu_stats":{"cpu_usage":{"total_usage":` + cpu +
			`},"throttling_data":{"periods":` + periods + `,"throttled_periods":` + throttled + `,"throttled_time":500000000}},
			"memory_stats":{"usage":` + memory + `,"stats":{"inactive_file":1000}}}`)
	}
	u := usageOf([]stats{
		sample("00", "1000000000", "100", "0", "5000"),
		sample("01", "1500000000", "110", "5", "9000"),
		sample("02", "3500000000", "120", "20", "8000"),
		sample("10", "5000000000", "200", "50", "7000"),
	}, 8*time.Second)
	want := usage{CPUs: 0.5, PeakCPUs: 2, PeakMemory: 8000, ThrottledShare: 0.5}
	if u != want {
		t.Errorf("usage = %+v, want %+v", u, want)
	}
	if u := usageOf(nil, time.Second); u != (usage{}) {
		t.Errorf("usage of nothing = %+v", u)
	}
}
