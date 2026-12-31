package metrics

import (
	"context"
	"fmt"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// Options are the counters and the configured clients. Every counter is required.
type Options struct {
	SignIns       metric.Int64Counter // auth1_sign_ins_total
	Refreshes     metric.Int64Counter // auth1_refresh_total
	Registrations metric.Int64Counter // auth1_registrations_total
	Challenges    metric.Int64Counter // auth1_challenges_total
	SecondFactors metric.Int64Counter // auth1_second_factor_total
	Clients       []string            // the ids of the configured clients
}

// Metrics implements app.Metrics. It holds every series it may ever have, each started at 0, and
// counts nothing else: a client that is not configured, or a value outside TDD-08 §5.2, adds no
// series (G-6), and increase() sees the first event of each. It is safe for concurrent use.
type Metrics struct {
	o      Options
	series map[key]metric.MeasurementOption
}

// key is one series: its metric's kind and its label values, in the order of TDD-08 §5.2.
type key struct{ metric, a, b, c string }

// The metrics, as they stand in a key.
const (
	signIn       = "sign_in"
	refresh      = "refresh"
	registration = "registration"
	challenge    = "challenge"
	secondFactor = "second_factor"
)

// factorKinds are the kind labels of auth1_second_factor_total.
var factorKinds = map[flow.SecondFactor]string{flow.SecondTOTP: "totp", flow.SecondRecoveryCode: "rcode"}

// New returns the metrics, every series started at 0, or an error naming what is missing: without
// clients, every sign-in, refresh and registration would go uncounted.
func New(o Options) (*Metrics, error) {
	var missing []string
	for _, c := range []struct {
		name string
		nil  bool
	}{
		{"SignIns", o.SignIns == nil}, {"Refreshes", o.Refreshes == nil}, {"Registrations", o.Registrations == nil},
		{"Challenges", o.Challenges == nil}, {"SecondFactors", o.SecondFactors == nil},
	} {
		if c.nil {
			missing = append(missing, c.name)
		}
	}
	if len(o.Clients) == 0 {
		missing = append(missing, "Clients")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("metrics: missing %s", strings.Join(missing, ", "))
	}
	m := &Metrics{o: o, series: map[key]metric.MeasurementOption{}}
	for _, id := range o.Clients {
		client := attribute.String("client", id)
		for _, step := range flow.Steps() {
			for _, res := range app.SignInLabels(step) {
				m.start(o.SignIns, key{signIn, id, string(step), string(res)},
					client, attribute.String("step", string(step)), attribute.String("result", string(res)))
			}
		}
		for _, res := range app.RefreshLabels() {
			m.start(o.Refreshes, key{refresh, id, string(res), ""}, client, attribute.String("result", string(res)))
		}
		for _, st := range app.RegistrationStages() {
			m.start(o.Registrations, key{registration, id, string(st), ""}, client, attribute.String("stage", string(st)))
		}
	}
	for _, p := range flow.Purposes() {
		for _, res := range app.ChallengeLabels() {
			m.start(o.Challenges, key{challenge, string(p), string(res), ""},
				attribute.String("purpose", string(p)), attribute.String("result", string(res)))
		}
	}
	for _, kind := range factorKinds {
		for _, ok := range []bool{true, false} {
			m.start(o.SecondFactors, key{secondFactor, kind, factorResult(ok), ""},
				attribute.String("kind", kind), attribute.String("result", factorResult(ok)))
		}
	}
	return m, nil
}

// start makes the series k of counter c, at 0.
func (m *Metrics) start(c metric.Int64Counter, k key, labels ...attribute.KeyValue) {
	set := metric.WithAttributeSet(attribute.NewSet(labels...))
	m.series[k] = set
	c.Add(context.Background(), 0, set)
}

// add adds n to the series k of c, if there is one, though ctx has ended.
func (m *Metrics) add(ctx context.Context, c metric.Int64Counter, k key, n int) {
	if set, ok := m.series[k]; ok {
		c.Add(context.WithoutCancel(ctx), int64(n), set)
	}
}

// factorResult is the result label of auth1_second_factor_total.
func factorResult(ok bool) string {
	if ok {
		return "ok"
	}
	return "invalid"
}

// SignIn implements app.Metrics.
func (m *Metrics) SignIn(ctx context.Context, clientID string, step flow.Step, result app.SignInLabel) {
	m.add(ctx, m.o.SignIns, key{signIn, clientID, string(step), string(result)}, 1)
}

// Refresh implements app.Metrics.
func (m *Metrics) Refresh(ctx context.Context, clientID string, result app.RefreshLabel) {
	m.add(ctx, m.o.Refreshes, key{refresh, clientID, string(result), ""}, 1)
}

// Registration implements app.Metrics.
func (m *Metrics) Registration(ctx context.Context, clientID string, stage app.RegistrationStage) {
	m.add(ctx, m.o.Registrations, key{registration, clientID, string(stage), ""}, 1)
}

// Challenge implements app.Metrics.
func (m *Metrics) Challenge(ctx context.Context, p flow.Purpose, result app.ChallengeLabel, n int) {
	m.add(ctx, m.o.Challenges, key{challenge, string(p), string(result), ""}, n)
}

// SecondFactor implements app.Metrics.
func (m *Metrics) SecondFactor(ctx context.Context, kind flow.SecondFactor, ok bool) {
	m.add(ctx, m.o.SecondFactors, key{secondFactor, factorKinds[kind], factorResult(ok), ""}, 1)
}
