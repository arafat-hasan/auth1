package main

import "time"

// stats is what the load test reads of a container's state in Docker's API: cumulative CPU time and
// throttling, and the memory now.
type stats struct {
	Read time.Time `json:"read"`
	CPU  struct {
		Usage struct {
			Total uint64 `json:"total_usage"` // ns
		} `json:"cpu_usage"`
		Throttling struct {
			Periods   uint64 `json:"periods"`
			Throttled uint64 `json:"throttled_periods"`
		} `json:"throttling_data"`
	} `json:"cpu_stats"`
	Memory struct {
		Usage uint64            `json:"usage"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
}

// workingSet is the memory that the kernel cannot take back, which counts against the limit, as the
// kubelet reckons it.
func (s stats) workingSet() uint64 {
	files := s.Memory.Stats["inactive_file"] + s.Memory.Stats["total_inactive_file"] // cgroup v2, v1
	return s.Memory.Usage - min(files, s.Memory.Usage)
}

// usage is what a container used during a run. ThrottledShare is the share of its scheduling periods
// (100 ms) in which it had used up its CPU limit.
type usage struct {
	CPUs           float64 `json:"cpus"`
	PeakCPUs       float64 `json:"peak_cpus"`
	PeakMemory     uint64  `json:"peak_memory"`
	ThrottledShare float64 `json:"throttled_share"`
}

// usageOf sums up the samples of a run, the first and the last taken just outside it. The mean is over
// the time the load lasted, since k6 also takes time to start; the peak is over a second. A peak of
// memory shorter than that can be missed: it is the kill that shows one.
func usageOf(samples []stats, load time.Duration) usage {
	var u usage
	if len(samples) < 2 {
		return u
	}
	first, last := samples[0], samples[len(samples)-1]
	u.CPUs = float64(last.CPU.Usage.Total-min(first.CPU.Usage.Total, last.CPU.Usage.Total)) / float64(load.Nanoseconds())
	if periods := last.CPU.Throttling.Periods - min(first.CPU.Throttling.Periods, last.CPU.Throttling.Periods); periods > 0 {
		u.ThrottledShare = float64(last.CPU.Throttling.Throttled-first.CPU.Throttling.Throttled) / float64(periods)
	}
	before := first
	for _, s := range samples {
		u.PeakMemory = max(u.PeakMemory, s.workingSet())
		// Two readings in short succession say nothing about a second.
		if took := s.Read.Sub(before.Read); took >= 500*time.Millisecond && s.CPU.Usage.Total >= before.CPU.Usage.Total {
			u.PeakCPUs = max(u.PeakCPUs, float64(s.CPU.Usage.Total-before.CPU.Usage.Total)/float64(took.Nanoseconds()))
		}
		before = s
	}
	return u
}
