package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain"
)

// SMSGrant is what SMSBudget.Take gave: how many messages may go, from none to as many as asked,
// and Reset, the time until the next hour's budget, above 0.
type SMSGrant struct {
	Granted int
	Reset   time.Duration
}

// SMSLeft is what is left of the hour's budget, the whole of it, and the time until the next hour's.
type SMSLeft struct {
	Left  int
	Limit int
	Reset time.Duration
}

// SMSBudget is the deployment's budget of SMS messages per hour (L-13, TDD-07 §6). It counts every
// message written, whatever the account, flow or purpose. Hours are the store's, in UTC.
type SMSBudget interface {
	// Take takes up to n messages from the hour's budget, in the caller's transaction, which gives
	// them back when it rolls back. It locks the budget to the end of the transaction, so that
	// concurrent takers never pass the limit: call it after every other lock (G-5), and only for
	// messages by SMS.
	Take(ctx context.Context, n int) (SMSGrant, error)
	// Left reads the budget and locks nothing, so another transaction may take what it reports.
	Left(ctx context.Context) (SMSLeft, error)
}

// ErrSMSBudgetSpent marks the refusal of a message by SMS over the budget. The error that carries it is
// also the UNAVAILABLE *domain.Error to answer; the mark tells it from a store failure.
var ErrSMSBudgetSpent = errors.New("sms budget spent")

// refusedSend reports whether err is Challenges' refusal of a send: by the per-address limits
// (RESEND_TOO_SOON, RATE_LIMITED) or by the SMS budget. The refused
// batch wrote nothing, but SendAll may have written others before it.
func refusedSend(err error) bool {
	return hasCode(err, domain.CodeResendTooSoon, domain.CodeRateLimited) || errors.Is(err, ErrSMSBudgetSpent)
}

// smsBudgetSpent is the refusal, to be retried when the next hour's budget starts.
func smsBudgetSpent(reset time.Duration) error {
	return fmt.Errorf("%w: %w", ErrSMSBudgetSpent, &domain.Error{Code: domain.CodeUnavailable,
		Detail: "Text messages cannot be sent now; try again later.", RetryAfter: max(ceilSecond(reset), time.Second)})
}
