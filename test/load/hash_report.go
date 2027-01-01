package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func goVersion() string { return runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH }

// cgroup is what the kernel says of the container it is read in (cgroup v2).
type cgroup struct{ peak, periods, throttled uint64 }

// readCgroup reads the container's own group; what is not there stays 0.
func readCgroup() cgroup {
	var c cgroup
	number := func(s string) uint64 {
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return 0
		}
		return n
	}
	if data, err := os.ReadFile("/sys/fs/cgroup/memory.peak"); err == nil {
		c.peak = number(string(data))
	}
	data, err := os.ReadFile("/sys/fs/cgroup/cpu.stat")
	if err != nil {
		return c
	}
	for line := range strings.Lines(string(data)) {
		switch name, value, _ := strings.Cut(line, " "); name {
		case "nr_periods":
			c.periods = number(value)
		case "nr_throttled":
			c.throttled = number(value)
		}
	}
	return c
}

// hashReport is the results of "hash", as results.json has them.
type hashReport struct {
	Environment environment `json:"environment"`
	Deployment  deployment  `json:"deployment"`
	CPUSet      string      `json:"cpu_set"`
	Runs        int         `json:"runs"`
	Hashes      int         `json:"hashes_a_run"`
	Points      []hashPoint `json:"points"`
}

func (p hashPoint) line() string {
	name := fmt.Sprintf("%s, %d iterations, %d at once: ", p.Memory, p.Iterations, p.AtOnce)
	if p.Killed {
		return name + "killed for memory"
	}
	m, t := spreadOf(p.Median), spreadOf(p.Throughput)
	return name + fmt.Sprintf("%.0f ms (%.0f–%.0f), %.1f a second", m.Median, m.Min, m.Max, t.Median)
}

func (r hashReport) write(dir string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return errors.Join(os.WriteFile(filepath.Join(dir, "results.json"), append(data, '\n'), 0o600),
		os.WriteFile(filepath.Join(dir, "report.md"), []byte(r.markdown()), 0o600))
}

func (r hashReport) markdown() string {
	var b strings.Builder
	heading(&b, "One Argon2id hash", r.Environment, true) // nothing else runs
	for _, p := range r.Points {
		if p.Go != "" {
			fmt.Fprintf(&b, "| Go | %s |\n", p.Go)
			break
		}
	}
	fmt.Fprintf(&b, "| Container | %g CPU; CPU set: %s |\n| Runs | %d of %d hashes each |\n\n", r.Deployment.CPUs, cpuSet(r.CPUSet), r.Runs, r.Hashes)
	b.WriteString("Each figure is the median of the runs, with the lowest and the highest in brackets.\n\n")
	b.WriteString("| Memory | Iterations | At once | Container, `GOMEMLIMIT` | Median ms | p95 ms | Hashes a second | Memory, peak MiB | Periods throttled % |\n|---|---|---|---|---|---|---|---|---|\n")
	show := func(values []float64) string { return spreadOf(values).show("%.1f") }
	for _, p := range r.Points {
		if p.Killed {
			fmt.Fprintf(&b, "| %s | %d | %d | %s, %s | killed for memory | | | | |\n", p.Memory, p.Iterations, p.AtOnce, p.PodMemory, p.GoMemory)
			continue
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %s, %s | %s | %s | %s | %d | %.0f |\n", p.Memory, p.Iterations, p.AtOnce, p.PodMemory, p.GoMemory,
			show(p.Median), show(p.P95), show(p.Throughput), p.PeakMemory>>20, p.ThrottledShare*100)
	}
	return b.String()
}
