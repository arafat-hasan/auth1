package main

import (
	"reflect"
	"testing"

	"github.com/arafat-hasan/auth1/internal/config"
)

// TestReadDeployment: the load test's defaults are the limits and settings of deploy/k8s, the
// deployment that SDD §5's latencies are for: two replicas of 2 CPU.
func TestReadDeployment(t *testing.T) {
	t.Parallel()
	d, err := readDeployment(repoRoot())
	if err != nil {
		t.Fatal(err)
	}
	if d.Replicas != 2 || d.CPUs != 2 {
		t.Errorf("%d replicas of %v CPU, want the 2 of 2 that the targets are for", d.Replicas, d.CPUs)
	}
	a := d.Argon2
	if want := (256*config.MiB + config.ByteSize(a.MaxConcurrent)*a.Memory) * 5 / 4; d.Memory != want {
		t.Errorf("memory limit %s, want %s", d.Memory, want)
	}
	if a.Iterations < 2 || a.QueueTimeout <= 0 || d.MaxConns < 1 {
		t.Errorf("argon2 %+v, max_conns %d: not read", a, d.MaxConns)
	}
}

// TestStackConfig: the stack runs auth1 with the defaults wherever they cost time or refuse
// requests. A raised limit or a longer queue would measure another service.
func TestStackConfig(t *testing.T) {
	t.Parallel()
	cfg, err := config.Load(stackConfig(repoRoot()), nil)
	if err != nil {
		t.Fatal(err)
	}
	def := config.Default()
	for name, pair := range map[string][2]any{
		"rate_limits": {cfg.RateLimits, def.RateLimits},
		"passwords":   {cfg.Passwords, def.Passwords},
		"tokens":      {cfg.Tokens, def.Tokens},
		"retention":   {cfg.Retention, def.Retention},
		"outbox":      {cfg.Outbox, def.Outbox},
		"timeout":     {cfg.Database.AcquireTimeout, def.Database.AcquireTimeout},
		"mfa":         {cfg.Clients[0].MFA, config.MFAOptional},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s = %+v, want the default %+v", name, pair[0], pair[1])
		}
	}
}

// TestQuantity: the two Kubernetes units that the manifests use.
func TestQuantity(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]float64{"2": 2, "1.5": 1.5, "500m": 0.5} {
		if got, err := cpuQuantity(in); err != nil || got != want {
			t.Errorf("cpuQuantity(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for in, want := range map[string]config.ByteSize{"640Mi": 640 * config.MiB, "1Gi": config.GiB} {
		if got, err := memoryQuantity(in); err != nil || got != want {
			t.Errorf("memoryQuantity(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := memoryQuantity("640M"); err == nil {
		t.Error("memoryQuantity accepted a unit it does not know")
	}
}
