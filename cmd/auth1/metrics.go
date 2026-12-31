package main

import (
	"context"
	"log/slog"
	"slices"
	"strconv"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	outcome "github.com/arafat-hasan/auth1/internal/adapters/metrics"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/health"
	"github.com/arafat-hasan/auth1/internal/http/middleware/caller"
	"github.com/arafat-hasan/auth1/internal/telemetry"
	"github.com/arafat-hasan/auth1/internal/worker/stats"
)

// newOutcomes builds the outcome counters of the flows (TDD-08 §5.2), for the configured clients.
func newOutcomes(cfg *config.Config, m *telemetry.Metrics) (*outcome.Metrics, error) {
	var o outcome.Options
	for _, c := range cfg.Clients {
		o.Clients = append(o.Clients, c.ID)
	}
	var err error
	if o.SignIns, err = m.Counter("auth1_sign_ins_total"); err != nil {
		return nil, err
	}
	if o.Refreshes, err = m.Counter("auth1_refresh_total"); err != nil {
		return nil, err
	}
	if o.Registrations, err = m.Counter("auth1_registrations_total"); err != nil {
		return nil, err
	}
	if o.Challenges, err = m.Counter("auth1_challenges_total"); err != nil {
		return nil, err
	}
	if o.SecondFactors, err = m.Counter("auth1_second_factor_total"); err != nil {
		return nil, err
	}
	return outcome.New(o)
}

// startCounters adds 0 to every series that the other counters of TDD-08 §5.2 can have, so that a
// fresh start exposes them and their first increment is an increase. The outcome counters start
// themselves (outcome.New). callers maps the configured callers to their scopes.
func startCounters(ctx context.Context, m *telemetry.Metrics, callers map[string][]string) error {
	sets := map[string][]attribute.Set{
		"auth1_hash_rejected_total":       {attribute.NewSet()},
		"auth1_rate_limiter_errors_total": {attribute.NewSet()},
		"auth1_sms_sent_total":            {attribute.NewSet()},
	}
	add := func(name string, labels ...attribute.KeyValue) {
		sets[name] = append(sets[name], attribute.NewSet(labels...))
	}
	for _, r := range []app.ResolveResult{app.ResolveOK, app.ResolvePartial, app.ResolveDenied} {
		add("auth1_resolver_requests_total", attribute.String("result", string(r)))
	}
	for _, r := range app.Rules() {
		add("auth1_rate_limited_total", attribute.String("rule", string(r)))
	}
	denied := []string{caller.UnknownCaller}
	for id, scopes := range callers {
		denied = append(denied, id)
		if slices.Contains(scopes, introspectScope) {
			for _, active := range []bool{true, false} {
				add("auth1_introspections_total", attribute.String("caller", id), attribute.String("active", strconv.FormatBool(active)))
			}
		}
	}
	for _, scope := range serviceScopes() {
		for _, id := range denied {
			add("auth1_service_calls_denied_total", attribute.String("caller", id), attribute.String("scope", scope))
		}
	}
	for name, series := range sets {
		c, err := m.Counter(name)
		if err != nil {
			return err
		}
		for _, labels := range series {
			c.Add(ctx, 0, metric.WithAttributeSet(labels))
		}
	}
	return nil
}

// introspectScope is the scope introspection needs (x-auth1-scope in api/openapi.yaml).
var introspectScope = gen.Operations["introspectToken"].Scope

// serviceScopes returns the scopes the service operations need, sorted.
func serviceScopes() []string {
	var out []string
	for _, op := range gen.Operations {
		if op.Scope != "" {
			out = append(out, op.Scope)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// checkDraining is the readiness check that fails while the replica stops. It is no dependency.
const checkDraining = "draining"

// newStats builds the worker that reads auth1_dependency_up from checks and
// auth1_expired_flow_age_seconds from flows.
func newStats(checks *health.Checker, flows *postgres.Flows, m *telemetry.Metrics, logger *slog.Logger) (*stats.Stats, error) {
	up, err := m.Gauge("auth1_dependency_up")
	if err != nil {
		return nil, err
	}
	age, err := m.Gauge("auth1_expired_flow_age_seconds")
	if err != nil {
		return nil, err
	}
	return stats.New(stats.Options{
		Dependencies: func(ctx context.Context) map[string]error {
			out := checks.Check(ctx)
			delete(out, checkDraining)
			return out
		},
		DependencyUp: up,
		ExpiredFlow:  flows.OldestExpired, ExpiredFlowAge: age, Logger: logger,
	})
}
