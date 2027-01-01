package main

import (
	"encoding/json"
	"fmt"
	"slices"
)

// result is one measured run.
type result struct {
	Step     float64               `json:"step"` // the factor on the rates
	Run      int                   `json:"run"`
	Flows    map[string]flowResult `json:"flows"`
	Auth1    observed              `json:"auth1"`
	Replicas []replicaResult       `json:"replicas"`
	Others   map[string]usage      `json:"others"`  // PostgreSQL, Redis and k6
	Crossed  []string              `json:"crossed"` // k6's thresholds
	Failures []string              `json:"failures"`
}

// flowResult is what k6 saw of a flow.
type flowResult struct {
	Rate         float64 `json:"rate"` // asked for, a second
	Requests     float64 `json:"requests"`
	Wrong        float64 `json:"wrong_answers"`
	Dropped      float64 `json:"dropped_iterations"`
	Milliseconds latency `json:"milliseconds"`
	// In an overload, the sign-ins that were answered 200 and 503 apart.
	Answered latency `json:"answered_milliseconds,omitzero"`
	Refused  latency `json:"refused_milliseconds,omitzero"`
}

// latency is the summary of a k6 trend, in milliseconds.
type latency struct {
	Min    float64 `json:"min"`
	Median float64 `json:"med"`
	P95    float64 `json:"p(95)"`
	P99    float64 `json:"p(99)"`
	Max    float64 `json:"max"`
	Count  float64 `json:"count"`
}

// quantiles are of one of auth1's histograms, in seconds, estimated from its buckets.
type quantiles struct {
	Count  float64 `json:"count"`
	Mean   float64 `json:"mean"`
	Median float64 `json:"median"`
	P95    float64 `json:"p95"`
	P99    float64 `json:"p99"`
	Finest float64 `json:"finest"` // the first bucket's bound: a value below it is only known to be below it
}

func quantilesOf(h histogram) quantiles {
	q := quantiles{Count: h.Count, Median: h.quantile(0.5), P95: h.quantile(0.95), P99: h.quantile(0.99)}
	if h.Count > 0 {
		q.Mean, q.Finest = h.Sum/h.Count, h.Bounds[0]
	}
	return q
}

// observed is what a run added to auth1's metrics, over all replicas.
type observed struct {
	Hash     quantiles `json:"hash_seconds"`
	HashWait quantiles `json:"hash_queue_seconds"`
	PoolWait quantiles `json:"db_pool_wait_seconds"`

	Hashes        float64 `json:"hashes"`
	Rejected      float64 `json:"hashes_rejected"`
	Refreshes     float64 `json:"refreshes"`
	Grace         float64 `json:"refresh_grace"`
	Reuse         float64 `json:"refresh_reuse"`
	RateLimited   float64 `json:"rate_limited"`
	LimiterErrors float64 `json:"rate_limiter_errors"`
}

// observe sums up what each replica's metrics gained from before to after, two readings of the same
// replicas in the same order.
func observe(before, after []scrape) observed {
	var o observed
	var hash, hashWait, poolWait histogram
	for i := range after {
		gained := func(h histogram, name string) histogram {
			return h.plus(after[i].histogram(name).minus(before[i].histogram(name)))
		}
		hash = gained(hash, "auth1_hash_duration_seconds")
		hashWait = gained(hashWait, "auth1_hash_queue_seconds")
		poolWait = gained(poolWait, "auth1_db_pool_wait_seconds")
		count := func(name, label, value string) float64 {
			return after[i].counter(name, label, value) - before[i].counter(name, label, value)
		}
		o.Rejected += count("auth1_hash_rejected_total", "", "")
		o.Refreshes += count("auth1_refresh_total", "result", "ok")
		o.Grace += count("auth1_refresh_total", "result", "grace")
		o.Reuse += count("auth1_refresh_total", "result", "reuse")
		o.RateLimited += count("auth1_rate_limited_total", "", "")
		o.LimiterErrors += count("auth1_rate_limiter_errors_total", "", "")
	}
	o.Hash, o.HashWait, o.PoolWait, o.Hashes = quantilesOf(hash), quantilesOf(hashWait), quantilesOf(poolWait), hash.Count
	return o
}

// replicaResult is a replica after a run.
type replicaResult struct {
	Name      string `json:"name"`
	Running   bool   `json:"running"`
	Restarted bool   `json:"restarted"`
	OOMKilled bool   `json:"oom_killed"`
	ExitCode  int    `json:"exit_code"`
	Usage     usage  `json:"usage"`
}

// deaths says which replicas did not live through the run.
func (r result) deaths() []string {
	var out []string
	for _, c := range r.Replicas {
		switch {
		case c.OOMKilled:
			out = append(out, c.Name+" was killed for memory")
		case !c.Running:
			out = append(out, fmt.Sprintf("%s stopped with %d", c.Name, c.ExitCode))
		case c.Restarted:
			out = append(out, c.Name+" started again during the run")
		}
	}
	return out
}

// judge returns why a run does not count as right, nothing when it does: a threshold of k6, a replica that
// did not live through it, or a sign that it measured something else than it says. In an overload a refused
// hash is right, and a run without one was none.
func judge(r result, overload bool) []string {
	failures := append(slices.Clone(r.Crossed), r.deaths()...)
	add := func(format string, args ...any) { failures = append(failures, fmt.Sprintf(format, args...)) }
	a, signIns := r.Auth1, r.Flows["signin"].Requests
	if a.Hashes > signIns {
		add("%v hashes for %v sign-ins: a seeded hash was not made with the parameters measured", a.Hashes, signIns)
	}
	if again := a.Grace + a.Reuse; again > 0 {
		add("%v refresh tokens were sent again after their rotation", again)
	}
	if a.RateLimited > 0 {
		add("%v requests met a rate limit", a.RateLimited)
	}
	// Past its capacity auth1 has no CPU left to read Redis's answer in time: the report has how often.
	if a.LimiterErrors > 0 && !overload {
		add("%v requests passed without a rate limit, since Redis did not answer in time", a.LimiterErrors)
	}
	switch {
	case !overload && a.Rejected > 0:
		add("%v hashes were refused", a.Rejected)
	case overload && a.Rejected == 0:
		add("no hash was refused, so this was no overload: raise -steps")
	}
	return failures
}

// readSummary reads k6's summary export: what it says of each flow, and the thresholds that were
// crossed, sorted. k6 writes true beside those.
func readSummary(data []byte, flows []string) (map[string]flowResult, []string, error) {
	var summary struct {
		Metrics map[string]json.RawMessage `json:"metrics"`
	}
	if err := json.Unmarshal(data, &summary); err != nil {
		return nil, nil, fmt.Errorf("k6's summary: %w", err)
	}
	var crossed []string
	for name, raw := range summary.Metrics {
		var m struct {
			Thresholds map[string]bool `json:"thresholds"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, nil, fmt.Errorf("k6's summary, %s: %w", name, err)
		}
		for limit, failed := range m.Thresholds {
			if failed {
				crossed = append(crossed, name+": "+limit)
			}
		}
	}
	slices.Sort(crossed)
	out := make(map[string]flowResult, len(flows))
	for _, flow := range flows {
		var (
			f       flowResult
			reqs    struct{ Count float64 }
			checks  struct{ Fails float64 }
			dropped struct{ Count float64 }
		)
		for _, part := range []struct {
			metric, tags string
			into         any
			optional     bool
		}{
			{"http_req_duration", "", &f.Milliseconds, false},
			{"http_reqs", "", &reqs, false},
			{"checks", "", &checks, false},
			{"dropped_iterations", "", &dropped, false},
			{"http_req_duration", ",status:200", &f.Answered, true},
			{"http_req_duration", ",status:503", &f.Refused, true},
		} {
			name := part.metric + "{scenario:" + flow + part.tags + "}"
			raw, ok := summary.Metrics[name]
			if !ok && part.optional {
				continue
			}
			if !ok {
				return nil, nil, fmt.Errorf("k6's summary has no %s", name)
			}
			if err := json.Unmarshal(raw, part.into); err != nil {
				return nil, nil, fmt.Errorf("k6's summary, %s: %w", name, err)
			}
		}
		f.Requests, f.Wrong, f.Dropped = reqs.Count, checks.Fails, dropped.Count
		out[flow] = f
	}
	return out, crossed, nil
}

// spread is a figure over several runs.
type spread struct{ Min, Median, Max float64 }

func spreadOf(values []float64) spread {
	if len(values) == 0 {
		return spread{}
	}
	v := slices.Sorted(slices.Values(values))
	return spread{Min: v[0], Median: (v[(len(v)-1)/2] + v[len(v)/2]) / 2, Max: v[len(v)-1]}
}
