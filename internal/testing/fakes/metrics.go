package fakes

import (
	"context"
	"maps"
	"strings"
	"sync"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

var _ app.Metrics = (*Metrics)(nil)

// Metrics records the outcomes counted, unlike the adapter whatever the client and labels are. It
// is safe for concurrent use.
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

// SignIn implements app.Metrics.
func (m *Metrics) SignIn(_ context.Context, clientID string, step flow.Step, result app.SignInLabel) {
	m.add(1, "sign_in", clientID, string(step), string(result))
}

// Refresh implements app.Metrics.
func (m *Metrics) Refresh(_ context.Context, clientID string, result app.RefreshLabel) {
	m.add(1, "refresh", clientID, string(result))
}

// Registration implements app.Metrics.
func (m *Metrics) Registration(_ context.Context, clientID string, stage app.RegistrationStage) {
	m.add(1, "registration", clientID, string(stage))
}

// Challenge implements app.Metrics.
func (m *Metrics) Challenge(_ context.Context, p flow.Purpose, result app.ChallengeLabel, n int) {
	m.add(n, "challenge", string(p), string(result))
}

// SecondFactor implements app.Metrics.
func (m *Metrics) SecondFactor(_ context.Context, kind flow.SecondFactor, ok bool) {
	result := "invalid"
	if ok {
		result = "ok"
	}
	m.add(1, "second_factor", string(kind), result)
}
