package main

import (
	"testing"

	"github.com/arafat-hasan/auth1/internal/config"
)

// TestLoadRecoveryRefusesVia: recovery.via must be a configured identifier type of the email
// channel, since the reset link goes only by email (TDD-06 §7).
func TestLoadRecoveryRefusesVia(t *testing.T) {
	t.Parallel()
	for via, wantProblem := range map[string]bool{"email": false, "phone": true, "fax": true} {
		cfg := config.Default()
		cfg.Recovery.Via = via
		registry, problems := loadIdentifiers(&cfg)
		if len(problems) != 0 {
			t.Fatalf("identifiers: %v", problems)
		}
		problems = loadRecovery(&cfg, registry)
		if got := len(problems) == 1 && problems[0].Path == "recovery.via"; got != wantProblem {
			t.Errorf("via %q: problems %v; want a recovery.via problem: %t", via, problems, wantProblem)
		}
		if !wantProblem && len(problems) != 0 {
			t.Errorf("via %q: problems %v, want none", via, problems)
		}
	}
}
