package main

import (
	"strings"
	"testing"
)

// TestReport: the figures of several runs with their spread, and nothing said that the histogram does
// not know.
func TestReport(t *testing.T) {
	t.Parallel()
	run := func(n int, p95 float64, failures ...string) result {
		r := good()
		r.Step, r.Run, r.Failures = 1, n, failures
		r.Flows["signin"] = flowResult{Requests: 1200, Milliseconds: latency{P95: p95, Count: 1200}}
		r.Auth1.HashWait = quantiles{Count: 1200, P95: 0.004, P99: 0.03, Finest: 0.01}
		return r
	}
	r := report{
		Environment: environment{Host: dockerInfo{Architecture: "aarch64", CPUs: 4}},
		Plan:        loadPlan{Flow: "signin", Steps: []float64{1, 2}, Runs: 3, Rates: map[string]float64{"signin": 20}},
		Results:     []result{run(1, 210), run(2, 190), run(3, 250, "auth1-2 was killed for memory")},
	}
	got := r.markdown()
	for _, want := range []string{
		"not the figures of a production server", "no assembly", "shared CPUs", "No step had only right runs",
		"| signin | 20 | 1200 | 0.0 | 210.0 (190.0–250.0) |", "| < 10 | 30.0 |", "Run 3 failed: auth1-2 was killed for memory",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "## ×2") {
		t.Error("a step that did not run has a section")
	}
	r.Environment.Host.Architecture, r.Plan.CPUs.Apart = "x86_64", true
	if got := r.markdown(); strings.Contains(got, "not the figures") {
		t.Errorf("caveats for an amd64 host with CPU sets:\n%s", got)
	}
}

// TestParseLoad: the defaults are the targets of SDD §5, and no flag goes below a floor.
func TestParseLoad(t *testing.T) {
	t.Parallel()
	p, err := parseLoad(repoRoot(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Rates["signin"] != 20 || p.Rates["refresh"] != 200 || p.Rates["jwks"] != 200 || p.Runs < 3 || p.NoLatency || p.Overload {
		t.Errorf("the defaults are not the targets: %+v", p)
	}
	// Every virtual user of the three flows has its sessions.
	if n := p.users("signin", 1) + p.users("refresh", 1) + p.users("jwks", 1); p.sessions(1) != n*p.PerUser {
		t.Errorf("%d sessions for %d virtual users of %d each", p.sessions(1), n, p.PerUser)
	}
	// An overload is one of sign-ins alone.
	p.Overload = true
	if p.rate("signin", 6) != 120 || p.rate("refresh", 6) != 200 || p.rate("jwks", 6) != 200 {
		t.Errorf("an overload of 6: %v, %v and %v a second", p.rate("signin", 6), p.rate("refresh", 6), p.rate("jwks", 6))
	}
	for _, args := range []string{
		"-memory 18MiB", "-iterations 1", "-max-concurrent 0", "-lose 2", "-flow other", "-signin 0", "-steps 1,x",
		"-overload -flow jwks", "-auth1-cpuset 0-3", "-runs 0", "more",
	} {
		if _, err := parseLoad(repoRoot(), strings.Fields(args)); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

// TestCombinations: every combination of the lists, and none below a floor.
func TestCombinations(t *testing.T) {
	t.Parallel()
	got, err := combinations("19MiB, 64MiB", "2,3", "1,2,4")
	if err != nil || len(got) != 12 || got[11].Memory.String() != "64MiB" || got[11].Iterations != 3 || got[11].AtOnce != 4 {
		t.Errorf("combinations = %+v, %v", got, err)
	}
	for _, bad := range [][3]string{{"16MiB", "2", "1"}, {"64MiB", "1", "1"}, {"64MiB", "2", "0"}, {"x", "2", "1"}} {
		if _, err := combinations(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("combinations(%q) accepted", bad)
		}
	}
}

// TestTimeHashes: each run is timed, with no more hashes at once than asked for.
func TestTimeHashes(t *testing.T) {
	t.Parallel()
	points, err := combinations("19MiB", "2", "2")
	if err != nil {
		t.Fatal(err)
	}
	a := points[0].argon2()
	p, err := timeHashes(t.Context(), a, exampleSecrets(repoRoot()), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Median) != 2 || len(p.P95) != 2 || p.Median[0] <= 0 || p.P95[0] < p.Median[0] || p.Throughput[1] <= 0 {
		t.Errorf("timings = %+v", p)
	}
}
