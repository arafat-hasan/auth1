package botdefence

import (
	"context"

	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.BotDefence = AllowAll{}

// AllowAll allows every request.
type AllowAll struct{}

// Allow implements app.BotDefence.
func (AllowAll) Allow(context.Context, app.BotCheck) bool { return true }
