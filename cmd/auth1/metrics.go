package main

import (
	outcome "github.com/arafat-hasan/auth1/internal/adapters/metrics"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/telemetry"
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
