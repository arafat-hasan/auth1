package fakes

import (
	"context"
	"sync"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.SMSBudget = (*SMSBudget)(nil)

// SMSBudgetReset is the Reset an SMSBudget reports.
const SMSBudgetReset = 20 * time.Minute

// SMSBudget is an SMS budget in memory. It knows no transaction: what Take took stays taken when
// the caller rolls back. It is safe for concurrent use.
type SMSBudget struct {
	mu    sync.Mutex
	limit int
	left  int
	taken int
	err   error
}

// NewSMSBudget returns a budget of n messages.
func NewSMSBudget(n int) *SMSBudget { return &SMSBudget{limit: n, left: n} }

// Set makes n what is left.
func (b *SMSBudget) Set(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.left = n
}

// Fail makes every later call return err; nil restores the budget.
func (b *SMSBudget) Fail(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.err = err
}

// Taken returns how many messages were granted.
func (b *SMSBudget) Taken() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.taken
}

// Take implements app.SMSBudget.
func (b *SMSBudget) Take(_ context.Context, n int) (app.SMSGrant, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return app.SMSGrant{}, b.err
	}
	n = min(n, b.left)
	b.left -= n
	b.taken += n
	return app.SMSGrant{Granted: n, Reset: SMSBudgetReset}, nil
}

// Left implements app.SMSBudget.
func (b *SMSBudget) Left(context.Context) (app.SMSLeft, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return app.SMSLeft{Left: b.left, Limit: b.limit, Reset: SMSBudgetReset}, b.err
}
