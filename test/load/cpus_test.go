package main

import "testing"

// TestShareCPUs: auth1, its databases and k6 never share a CPU, and where there are too few nobody is
// kept to any, which the results then say.
func TestShareCPUs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name           string
		host, replicas int
		cpus           float64
		want           cpuPlan
	}{
		{"two replicas of two on 8", 8, 2, 2, cpuPlan{Auth1: "0-3", Infra: "4-5", K6: "6-7", Apart: true}},
		{"what is left is shared", 11, 2, 2, cpuPlan{Auth1: "0-3", Infra: "4-7", K6: "8-10", Apart: true}},
		{"one each", 6, 2, 2, cpuPlan{Auth1: "0-3", Infra: "4", K6: "5", Apart: true}},
		{"part of a CPU takes a whole one", 4, 1, 1.5, cpuPlan{Auth1: "0-1", Infra: "2", K6: "3", Apart: true}},
		{"a single CPU", 3, 1, 1, cpuPlan{Auth1: "0", Infra: "1", K6: "2", Apart: true}},
		{"too few", 4, 2, 2, cpuPlan{}},
		{"one short", 5, 2, 2, cpuPlan{}},
	} {
		if got := shareCPUs(tt.host, tt.replicas, tt.cpus); got != tt.want {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
}
