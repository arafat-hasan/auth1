package fakes

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

var _ app.Metrics = (*Metrics)(nil)

// Metrics records the outcomes counted, whatever the client is. A label value outside TDD-08 §5.2, which
// the adapter drops without a word, panics here, so that a test sees it. It is safe for concurrent use.
type Metrics struct {
	mu     sync.Mutex
	counts map[string]int
}

// NewMetrics returns a Metrics with nothing counted.
func NewMetrics() *Metrics { return &Metrics{counts: map[string]int{}} }

// Take returns what was counted since the last Take, and forgets it. The keys are the metric and
// its labels: "sign_in web first_factor ok", "refresh web grace", "registration web started",
// "challenge sign_in sent", "second_factor totp invalid".
func (m *Metrics) Take() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := maps.Clone(m.counts)
	clear(m.counts)
	return out
}

func (m *Metrics) add(n int, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counts[strings.Join(labels, " ")] += n
}

// known panics unless v is one of values.
func known[T ~string](what string, v T, values []T) {
	if !slices.Contains(values, v) {
		panic(fmt.Sprintf("fakes.Metrics: TDD-08 §5.2 has no %s %q", what, v))
	}
}

// SignIn implements app.Metrics.
func (m *Metrics) SignIn(_ context.Context, clientID string, step flow.Step, result app.SignInLabel) {
	known("sign-in step", step, flow.Steps())
	known("result of "+string(step), result, app.SignInLabels(step))
	m.add(1, "sign_in", clientID, string(step), string(result))
}

// Refresh implements app.Metrics.
func (m *Metrics) Refresh(_ context.Context, clientID string, result app.RefreshLabel) {
	known("refresh result", result, app.RefreshLabels())
	m.add(1, "refresh", clientID, string(result))
}

// Registration implements app.Metrics.
func (m *Metrics) Registration(_ context.Context, clientID string, stage app.RegistrationStage) {
	known("registration stage", stage, app.RegistrationStages())
	m.add(1, "registration", clientID, string(stage))
}

// Challenge implements app.Metrics.
func (m *Metrics) Challenge(_ context.Context, p flow.Purpose, result app.ChallengeLabel, n int) {
	known("challenge purpose", p, flow.Purposes())
	known("challenge result", result, app.ChallengeLabels())
	m.add(n, "challenge", string(p), string(result))
}

// SecondFactor implements app.Metrics.
func (m *Metrics) SecondFactor(_ context.Context, kind flow.SecondFactor, ok bool) {
	known("second factor", kind, []flow.SecondFactor{flow.SecondTOTP, flow.SecondRecoveryCode})
	result := "invalid"
	if ok {
		result = "ok"
	}
	m.add(1, "second_factor", string(kind), result)
}
