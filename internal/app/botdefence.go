package app

import (
	"context"
	"net/netip"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain"
)

// BotAction is what a request that bots abuse asks for.
type BotAction string

// The actions bot defence decides on (TDD-07 §9): each makes an account or sends a message for
// somebody who has proved nothing yet.
const (
	BotRegistration  BotAction = "registration"
	BotResume        BotAction = "registration_resume"
	BotPasswordReset BotAction = "password_reset"
	BotSignInCode    BotAction = "sign_in_code"
)

// BotCheck is the context of a request: never the identifier it names, so that a decision says
// nothing about an account (I-20) and an adapter cannot pass one on (G-6).
type BotCheck struct {
	Action   BotAction
	ClientID string
	Origin   string // the Origin header, empty when absent
	IP       netip.Addr
}

// BotDefence decides whether a request may go on (SDD O-8). It is called after the per-IP limits
// that come first and before any lookup. An adapter that cannot decide allows, as the rate limits do.
type BotDefence interface {
	Allow(ctx context.Context, c BotCheck) bool
}

// botRetryAfter is the retry time of a request that bot defence refused.
const botRetryAfter = time.Minute

// checkBot refuses, with RATE_LIMITED, a request that b does not allow.
func checkBot(ctx context.Context, b BotDefence, c BotCheck) error {
	if b.Allow(ctx, c) {
		return nil
	}
	return &domain.Error{Code: domain.CodeRateLimited, Detail: "Too many requests; try again later.", RetryAfter: botRetryAfter}
}
