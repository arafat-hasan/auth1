package metrics_test

import (
	"context"
	"maps"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/arafat-hasan/auth1/internal/adapters/metrics"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/telemetry"
)

var _ app.Metrics = (*metrics.Metrics)(nil)

type rig struct {
	*metrics.Metrics
	reader *sdkmetric.ManualReader
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{reader: sdkmetric.NewManualReader()}
	var err error
	if r.Metrics, err = metrics.New(options(t, r.reader)); err != nil {
		t.Fatal(err)
	}
	return r
}

// options are the catalogue's counters read by reader, for the clients web and app.
func options(t *testing.T, reader sdkmetric.Reader) metrics.Options {
	t.Helper()
	m := telemetry.NewMetrics(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	o := metrics.Options{Clients: []string{"web", "app"}}
	var err error
	if o.SignIns, err = m.Counter("auth1_sign_ins_total"); err != nil {
		t.Fatal(err)
	}
	if o.Refreshes, err = m.Counter("auth1_refresh_total"); err != nil {
		t.Fatal(err)
	}
	if o.Registrations, err = m.Counter("auth1_registrations_total"); err != nil {
		t.Fatal(err)
	}
	if o.Challenges, err = m.Counter("auth1_challenges_total"); err != nil {
		t.Fatal(err)
	}
	if o.SecondFactors, err = m.Counter("auth1_second_factor_total"); err != nil {
		t.Fatal(err)
	}
	return o
}

// series returns every series as `name{k=v,…}` → value, the labels sorted by name.
func (r *rig) series(t *testing.T) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				var labels []string
				for _, kv := range dp.Attributes.ToSlice() {
					labels = append(labels, string(kv.Key)+"="+kv.Value.AsString())
				}
				out[m.Name+"{"+strings.Join(labels, ",")+"}"] = dp.Value
			}
		}
	}
	return out
}

// counted returns the series above 0.
func (r *rig) counted(t *testing.T) map[string]int64 {
	t.Helper()
	out := r.series(t)
	maps.DeleteFunc(out, func(_ string, n int64) bool { return n == 0 })
	return out
}

func TestCounts(t *testing.T) {
	r := newRig(t)
	// Counted after the request has ended all the same.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.SignIn(ctx, "web", flow.StepFirstFactor, app.SignInMFARequired)
	r.SignIn(ctx, "web", flow.StepSecondFactor, app.SignInOK)
	r.SignIn(ctx, "app", flow.StepEnrolment, app.SignInInvalid)
	r.Refresh(ctx, "web", app.RefreshGrace)
	r.Refresh(ctx, "web", app.RefreshGrace)
	r.Registration(ctx, "app", app.RegistrationDone)
	r.Challenge(ctx, flow.PurposeResetLink, app.ChallengeSent, 1)
	r.Challenge(ctx, flow.PurposeSignIn, app.ChallengeExpired, 7)
	r.SecondFactor(ctx, flow.SecondTOTP, true)
	r.SecondFactor(ctx, flow.SecondRecoveryCode, false)
	if diff := cmp.Diff(map[string]int64{
		"auth1_sign_ins_total{client=web,result=mfa_required,step=first_factor}": 1,
		"auth1_sign_ins_total{client=web,result=ok,step=second_factor}":          1,
		"auth1_sign_ins_total{client=app,result=invalid,step=enrolment}":         1,
		"auth1_refresh_total{client=web,result=grace}":                           2,
		"auth1_registrations_total{client=app,stage=completed}":                  1,
		"auth1_challenges_total{purpose=reset_link,result=sent}":                 1,
		"auth1_challenges_total{purpose=sign_in,result=expired}":                 7,
		"auth1_second_factor_total{kind=totp,result=ok}":                         1,
		"auth1_second_factor_total{kind=rcode,result=invalid}":                   1,
	}, r.counted(t)); diff != "" {
		t.Errorf("counted (-want +got):\n%s", diff)
	}
}

// TestSeriesAreClosed: every series is there at 0 from the start, and nothing adds another: an
// unknown client, or a value outside TDD-08 §5.2, is not counted (G-6).
func TestSeriesAreClosed(t *testing.T) {
	r := newRig(t)
	before := r.series(t)
	// Per client: 8 + 5 + 5 sign-ins, 4 refreshes, 3 registrations; 9 × 5 challenges, 2 × 2 factors.
	if want := 2*(18+4+3) + 45 + 4; len(before) != want {
		t.Errorf("%d series at the start; want %d", len(before), want)
	}
	for s, n := range before {
		if n != 0 {
			t.Errorf("%s starts at %d", s, n)
		}
	}
	ctx := t.Context()
	r.SignIn(ctx, "stranger", flow.StepFirstFactor, app.SignInOK)
	r.SignIn(ctx, "", flow.StepFirstFactor, app.SignInOK)
	r.SignIn(ctx, "web", flow.StepSecondFactor, app.SignInMFARequired)
	r.Refresh(ctx, "stranger", app.RefreshOK)
	r.Registration(ctx, "stranger", app.RegistrationBegun)
	r.Challenge(ctx, "other", app.ChallengeSent, 1)
	r.SecondFactor(ctx, flow.SecondNone, false)
	if diff := cmp.Diff(before, r.series(t)); diff != "" {
		t.Errorf("series (-before +after):\n%s", diff)
	}
}

func TestNewRefusesMissingCounter(t *testing.T) {
	o := options(t, sdkmetric.NewManualReader())
	o.Refreshes, o.SecondFactors = nil, nil
	if _, err := metrics.New(o); err == nil || !strings.Contains(err.Error(), "Refreshes, SecondFactors") {
		t.Errorf("New = %v; want an error naming the missing counters", err)
	}
}

func TestNewRefusesNoClients(t *testing.T) {
	o := options(t, sdkmetric.NewManualReader())
	o.Clients = nil
	if _, err := metrics.New(o); err == nil || !strings.Contains(err.Error(), "Clients") {
		t.Errorf("New = %v; want an error naming the clients", err)
	}
}
