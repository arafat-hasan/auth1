package app

import "context"

// commitHooksKey is the context key of the open transaction's hooks, a *CommitHooks.
type commitHooksKey struct{}

// CommitHooks are the functions AfterCommit registered in one transaction. The UnitOfWork makes
// them with WithCommitHooks and runs them with Run once it has committed; a savepoint that rolls
// back forgets the later ones. Like the transaction, they belong to one goroutine.
type CommitHooks struct {
	fns []func(context.Context)
	ran bool
}

// WithCommitHooks returns ctx for the function of a new transaction, and its hooks.
func WithCommitHooks(ctx context.Context) (context.Context, *CommitHooks) {
	h := &CommitHooks{}
	return context.WithValue(ctx, commitHooksKey{}, h), h
}

// Mark returns where the hooks stand, for Rewind.
func (h *CommitHooks) Mark() int { return len(h.fns) }

// Rewind forgets the hooks registered since mark.
func (h *CommitHooks) Rewind(mark int) { h.fns = h.fns[:mark] }

// Run runs the hooks in the order they were registered, with ctx, which must not carry the transaction.
// Call it once, after the commit.
func (h *CommitHooks) Run(ctx context.Context) {
	h.ran = true
	for _, fn := range h.fns {
		fn(ctx)
	}
}

// AfterCommit registers fn for the transaction ctx is in: it runs once the outermost
// UnitOfWork.Do has committed, and never when that rolls back, or when the savepoint it was
// registered under does. Outside a transaction it runs at once. It is for what must not outlive a
// rollback and cannot be part of the transaction, such as a metric (TDD-08 §5.2): fn does no
// blocking work and cannot fail. fn uses the context it is given, not ctx, which still carries the
// finished transaction.
func AfterCommit(ctx context.Context, fn func(context.Context)) {
	if h, ok := ctx.Value(commitHooksKey{}).(*CommitHooks); ok && !h.ran {
		h.fns = append(h.fns, fn)
		return
	}
	fn(ctx)
}
