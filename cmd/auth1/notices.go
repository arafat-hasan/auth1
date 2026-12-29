package main

import (
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
)

// newNotices builds the writer of security notices (TDD-06 §7) over a use case's accounts and outbox.
func newNotices(p registrationParts, accounts app.Accounts, outbox app.OutboxWriter) (*app.Notices, error) {
	d := p.cfg.Delivery
	return app.NewNotices(accounts, outbox, app.NewMessages(p.types), p.registry, system.Clock{}, newSMSBudget(p),
		app.NoticeOptions{RetiredAddressWindow: d.RetiredAddressWindow, NewSignIn: d.Notices.NewSignIn})
}
