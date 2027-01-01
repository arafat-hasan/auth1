package main

import (
	"strings"
	"testing"
)

// good is a run in which everything was right.
func good() result {
	return result{
		Flows:    map[string]flowResult{"signin": {Requests: 1200}, "refresh": {Requests: 12000}},
		Auth1:    observed{Hashes: 1200, Refreshes: 12000},
		Replicas: []replicaResult{{Name: "auth1-1", Running: true}, {Name: "auth1-2", Running: true}},
	}
}

// TestJudge: each thing that makes a run a failure, alone, and what does not.
func TestJudge(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		overload bool
		change   func(*result)
		want     string // in the one reason; empty for a pass
	}{
		{name: "nothing wrong", change: func(*result) {}},
		{name: "a threshold of k6", change: func(r *result) { r.Crossed = []string{"http_req_duration{scenario:signin}: p(95)<500"} }, want: "p(95)<500"},
		{name: "killed for memory", change: func(r *result) { r.Replicas[1].OOMKilled, r.Replicas[1].Running = true, false }, want: "auth1-2 was killed for memory"},
		{name: "stopped", change: func(r *result) { r.Replicas[0].Running, r.Replicas[0].ExitCode = false, 2 }, want: "auth1-1 stopped with 2"},
		{name: "started again", change: func(r *result) { r.Replicas[0].Restarted = true }, want: "auth1-1 started again"},
		{name: "one lost on purpose", change: func(r *result) { r.Replicas = r.Replicas[:1] }},
		{name: "two hashes a sign-in", change: func(r *result) { r.Auth1.Hashes = 2400 }, want: "2400 hashes for 1200 sign-ins"},
		{name: "reuse", change: func(r *result) { r.Auth1.Reuse = 1 }, want: "1 refresh tokens were sent again"},
		{name: "grace", change: func(r *result) { r.Auth1.Grace = 2 }, want: "2 refresh tokens were sent again"},
		{name: "a rate limit", change: func(r *result) { r.Auth1.RateLimited = 3 }, want: "3 requests met a rate limit"},
		{name: "no rate limit", change: func(r *result) { r.Auth1.LimiterErrors = 4 }, want: "4 requests passed without a rate limit"},
		{name: "refused hashes", change: func(r *result) { r.Auth1.Hashes, r.Auth1.Rejected = 1190, 10 }, want: "10 hashes were refused"},
		{name: "refused hashes past the capacity", overload: true, change: func(r *result) { r.Auth1.Hashes, r.Auth1.Rejected = 700, 500 }},
		{name: "late answers of Redis past the capacity", overload: true, change: func(r *result) {
			r.Auth1.Hashes, r.Auth1.Rejected, r.Auth1.LimiterErrors = 700, 500, 9
		}},
		{name: "an overload that was none", overload: true, change: func(*result) {}, want: "no hash was refused"},
		{name: "an overload that killed", overload: true, change: func(r *result) {
			r.Auth1.Hashes, r.Auth1.Rejected, r.Replicas[0].OOMKilled = 700, 500, true
		}, want: "auth1-1 was killed for memory"},
	} {
		r := good()
		tt.change(&r)
		got := judge(r, tt.overload)
		if tt.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: %q, want a pass", tt.name, got)
			}
			continue
		}
		if len(got) != 1 || !strings.Contains(got[0], tt.want) {
			t.Errorf("%s: %q, want one reason with %q", tt.name, got, tt.want)
		}
	}
}

const k6Summary = `{"root_group":{},"metrics":{
  "http_req_duration":{"med":1,"p(95)":9,"count":33},
  "http_req_duration{scenario:signin}":{"min":80,"med":100,"avg":101,"p(90)":110,"p(95)":120.5,"p(99)":130,"max":140,"count":30,"thresholds":{"p(95)<500":false}},
  "http_req_duration{scenario:signin,status:503}":{"p(95)":2010,"max":2050,"count":4,"thresholds":{"max>=0":false}},
  "checks{scenario:signin}":{"passes":29,"fails":1,"value":0.96,"thresholds":{"rate==1":true}},
  "dropped_iterations{scenario:signin}":{"count":2,"rate":0.1,"thresholds":{"count==0":true}},
  "http_reqs{scenario:signin}":{"count":30,"rate":10,"thresholds":{"count>=29":false}}}}`

// TestReadSummary: k6 writes true beside a threshold that was crossed.
func TestReadSummary(t *testing.T) {
	t.Parallel()
	flows, crossed, err := readSummary([]byte(k6Summary), []string{"signin"})
	if err != nil {
		t.Fatal(err)
	}
	f := flows["signin"]
	if f.Requests != 30 || f.Wrong != 1 || f.Dropped != 2 || f.Milliseconds.P95 != 120.5 || f.Milliseconds.Median != 100 || f.Refused.Count != 4 || f.Refused.Max != 2050 {
		t.Errorf("signin = %+v", f)
	}
	if len(crossed) != 2 || crossed[0] != "checks{scenario:signin}: rate==1" || crossed[1] != "dropped_iterations{scenario:signin}: count==0" {
		t.Errorf("crossed = %q", crossed)
	}
	if _, _, err := readSummary([]byte(k6Summary), []string{"refresh"}); err == nil {
		t.Error("a summary without the flow that ran was accepted")
	}
}

func TestSpread(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		in   []float64
		want spread
	}{
		{[]float64{3, 1, 2}, spread{Min: 1, Median: 2, Max: 3}},
		{[]float64{4, 1, 2, 3}, spread{Min: 1, Median: 2.5, Max: 4}},
		{[]float64{7}, spread{Min: 7, Median: 7, Max: 7}},
		{nil, spread{}},
	} {
		if got := spreadOf(tt.in); got != tt.want {
			t.Errorf("spreadOf(%v) = %+v, want %+v", tt.in, got, tt.want)
		}
	}
}
