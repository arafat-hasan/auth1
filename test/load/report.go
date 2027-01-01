package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// report is the results of a load test, as results.json has them.
type report struct {
	Environment environment `json:"environment"`
	Plan        loadPlan    `json:"plan"`
	Held        float64     `json:"held"` // the last step of which every run was right; 0 for none
	Results     []result    `json:"results"`
}

// line is a run in short.
func (r result) line() string {
	var parts []string
	for _, flow := range flowNames {
		if f, ok := r.Flows[flow]; ok {
			parts = append(parts, fmt.Sprintf("%s p95 %.0f ms", flow, f.Milliseconds.P95))
		}
	}
	if r.Auth1.Rejected > 0 {
		parts = append(parts, fmt.Sprintf("%v hashes refused", r.Auth1.Rejected))
	}
	if len(r.Failures) == 0 {
		parts = append(parts, "right")
	}
	return strings.Join(parts, ", ")
}

// write writes results.json and report.md into dir.
func (r report) write(dir string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return errors.Join(os.WriteFile(filepath.Join(dir, "results.json"), append(data, '\n'), 0o600),
		os.WriteFile(filepath.Join(dir, "report.md"), []byte(r.markdown()), 0o600))
}

// heading writes the part of a report that says where its figures are from.
func heading(b *strings.Builder, title string, e environment, apart bool) {
	fmt.Fprintf(b, "# %s\n\n", title)
	if c := e.Host.caveats(apart); len(c) > 0 {
		b.WriteString("**These are not the figures of a production server.**\n\n")
		for _, line := range c {
			b.WriteString("- " + line + "\n")
		}
		b.WriteString("\n")
	}
	h := e.Host
	fmt.Fprintf(b, "| | |\n|---|---|\n| Time | %s |\n| Commit | `%s` |\n", e.Time.Format(time.RFC3339), e.Commit)
	if e.Binary != "" {
		fmt.Fprintf(b, "| Binary | %s |\n", e.Binary)
	}
	fmt.Fprintf(b, "| Host | %d CPUs (%s, %s), %d MiB; siblings of CPU 0: %s |\n", h.CPUs, e.CPU, h.Architecture, h.Memory>>20, e.Siblings)
	fmt.Fprintf(b, "| System | %s, kernel %s, Docker %s, cgroup v%s |\n| Load average before | %s |\n", h.System, h.Kernel, h.Docker, h.CgroupVersion, e.LoadAvg)
	for _, image := range e.Images {
		fmt.Fprintf(b, "| Image | `%s` |\n", image)
	}
}

func cpuSet(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// markdown is the report for people.
func (r report) markdown() string {
	var b strings.Builder
	p, d := r.Plan, r.Plan.Deployment
	heading(&b, "Load test", r.Environment, p.CPUs.Apart)
	fmt.Fprintf(&b, "| Deployment | %d replicas of %g CPU and %s, `GOMEMLIMIT` %s, %d lost; `max_conns` %d |\n", d.Replicas, d.CPUs, d.Memory, d.goMemory(), p.Lose, d.MaxConns)
	fmt.Fprintf(&b, "| Argon2id | %s, %d iterations, parallelism %d, `max_concurrent` %d, `queue_timeout` %s |\n",
		d.Argon2.Memory, d.Argon2.Iterations, d.Argon2.Parallelism, d.Argon2.MaxConcurrent, d.Argon2.QueueTimeout)
	fmt.Fprintf(&b, "| CPU sets | auth1 %s, databases %s, k6 %s |\n", cpuSet(p.CPUs.Auth1), cpuSet(p.CPUs.Infra), cpuSet(p.CPUs.K6))
	fmt.Fprintf(&b, "| Load | %s, %d runs of %s a step after %s of warm-up; overload: %t; latency limits: %t |\n\n",
		p.Flow, p.Runs, p.Duration, p.WarmUp, p.Overload, !p.NoLatency && !p.Overload)
	if r.Held > 0 {
		fmt.Fprintf(&b, "Every run was right up to ×%g of the rates.\n\n", r.Held)
	} else {
		b.WriteString("**No step had only right runs.**\n\n")
	}
	b.WriteString("Each figure is the median of the runs, with the lowest and the highest in brackets.\n")
	for _, step := range p.Steps {
		var runs []result
		for _, x := range r.Results {
			if x.Step == step {
				runs = append(runs, x)
			}
		}
		if len(runs) > 0 {
			writeStep(&b, p, step, runs)
		}
	}
	return b.String()
}

// over shows a figure over the runs, multiplied by scale.
func over(runs []result, scale float64, format string, get func(result) float64) string {
	values := make([]float64, len(runs))
	for i, r := range runs {
		values[i] = get(r) * scale
	}
	return spreadOf(values).show(format)
}

// show is the median, with the lowest and the highest in brackets when they differ.
func (s spread) show(format string) string {
	low, high := fmt.Sprintf(format, s.Min), fmt.Sprintf(format, s.Max)
	if low == high {
		return low
	}
	return fmt.Sprintf(format+" (%s–%s)", s.Median, low, high)
}

// overQuantile is over for a quantile of a histogram, in milliseconds: one within the first bucket is only
// known to be below its bound.
func overQuantile(runs []result, of func(result) quantiles, get func(quantiles) float64) string {
	finest := 0.0
	for _, r := range runs {
		q := of(r)
		if get(q) > q.Finest {
			return over(runs, 1000, "%.1f", func(r result) float64 { return get(of(r)) })
		}
		finest = max(finest, q.Finest)
	}
	return fmt.Sprintf("< %g", finest*1000)
}

func writeStep(b *strings.Builder, p loadPlan, step float64, runs []result) {
	fmt.Fprintf(b, "\n## ×%g\n\n", step)
	b.WriteString("| Flow | Rate /s | Requests | Median ms | p95 ms | p99 ms | Longest ms | Wrong | Dropped |\n|---|---|---|---|---|---|---|---|---|\n")
	row := func(name string, get func(result) latency, flow string) {
		fmt.Fprintf(b, "| %s | %g | %s | %s | %s | %s | %s | %s | %s |\n", name, p.rate(flow, step),
			over(runs, 1, "%.0f", func(r result) float64 { return get(r).Count }),
			over(runs, 1, "%.1f", func(r result) float64 { return get(r).Median }),
			over(runs, 1, "%.1f", func(r result) float64 { return get(r).P95 }),
			over(runs, 1, "%.1f", func(r result) float64 { return get(r).P99 }),
			over(runs, 1, "%.1f", func(r result) float64 { return get(r).Max }),
			over(runs, 1, "%.0f", func(r result) float64 { return r.Flows[flow].Wrong }),
			over(runs, 1, "%.0f", func(r result) float64 { return r.Flows[flow].Dropped }))
	}
	for _, flow := range p.flows() {
		row(flow, func(r result) latency { return r.Flows[flow].Milliseconds }, flow)
		if p.Overload && flow == "signin" {
			row("signin, 200", func(r result) latency { return r.Flows[flow].Answered }, flow)
			row("signin, 503", func(r result) latency { return r.Flows[flow].Refused }, flow)
		}
	}

	b.WriteString("\n| In auth1 | Count | Mean ms | Median ms | p95 ms | p99 ms |\n|---|---|---|---|---|---|\n")
	for _, q := range []struct {
		name string
		get  func(result) quantiles
	}{
		{"One hash", func(r result) quantiles { return r.Auth1.Hash }},
		{"Wait for a hashing slot", func(r result) quantiles { return r.Auth1.HashWait }},
		{"Wait for a database connection", func(r result) quantiles { return r.Auth1.PoolWait }},
	} {
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n", q.name,
			over(runs, 1, "%.0f", func(r result) float64 { return q.get(r).Count }),
			over(runs, 1000, "%.1f", func(r result) float64 { return q.get(r).Mean }),
			overQuantile(runs, q.get, func(q quantiles) float64 { return q.Median }),
			overQuantile(runs, q.get, func(q quantiles) float64 { return q.P95 }),
			overQuantile(runs, q.get, func(q quantiles) float64 { return q.P99 }))
	}
	fmt.Fprintf(b, "\nRefused hashes: %s. Requests that passed without a rate limit, since Redis's answer came too late: %s.\n",
		over(runs, 1, "%.0f", func(r result) float64 { return r.Auth1.Rejected }),
		over(runs, 1, "%.0f", func(r result) float64 { return r.Auth1.LimiterErrors }))
	b.WriteString("The quantiles of this table are estimated within auth1's histogram buckets; the means are exact.\n")

	b.WriteString("\n| Container | CPUs, mean | CPUs, peak | Memory, peak MiB | Periods throttled % |\n|---|---|---|---|---|\n")
	used := func(name string, get func(result) usage) {
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n", name,
			over(runs, 1, "%.2f", func(r result) float64 { return get(r).CPUs }),
			over(runs, 1, "%.2f", func(r result) float64 { return get(r).PeakCPUs }),
			over(runs, 1.0/(1<<20), "%.0f", func(r result) float64 { return float64(get(r).PeakMemory) }),
			over(runs, 100, "%.0f", func(r result) float64 { return get(r).ThrottledShare }))
	}
	for i, c := range runs[0].Replicas {
		used(c.Name, func(r result) usage { return r.Replicas[i].Usage })
	}
	for _, name := range []string{"postgres", "redis", "k6"} {
		used(name, func(r result) usage { return r.Others[name] })
	}
	for _, r := range runs {
		for _, f := range r.Failures {
			fmt.Fprintf(b, "\n- Run %d failed: %s", r.Run, f)
		}
	}
	b.WriteString("\n")
}
