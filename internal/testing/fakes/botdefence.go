package fakes

import (
	"context"
	"slices"
	"sync"

	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.BotDefence = (*BotDefence)(nil)

// BotDefence allows every request until Refuse, and records what it was asked. It is safe for
// concurrent use.
type BotDefence struct {
	mu     sync.Mutex
	refuse bool
	checks []app.BotCheck
}

// Refuse makes every later request refused, or allowed again.
func (b *BotDefence) Refuse(refuse bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refuse = refuse
}

// Checks returns what it was asked, in order.
func (b *BotDefence) Checks() []app.BotCheck {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.checks)
}

// Allow implements app.BotDefence.
func (b *BotDefence) Allow(_ context.Context, c app.BotCheck) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.checks = append(b.checks, c)
	return !b.refuse
}
