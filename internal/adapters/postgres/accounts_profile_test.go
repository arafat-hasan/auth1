package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// TestSetProfile: SetProfile changes the fields it is given, seals the display name, and needs
// the account's lock.
func TestSetProfile(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	na := e.newAccount("", "")
	e.create(t, na)

	set := func(c account.ProfileChange) {
		t.Helper()
		e.do(t, func(ctx context.Context) error {
			if _, err := e.repo.GetForUpdate(ctx, na.ID); err != nil {
				return err
			}
			return e.repo.SetProfile(ctx, na.ID, c)
		})
	}
	read := func() account.Account {
		t.Helper()
		a, err := e.repo.Get(t.Context(), na.ID)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	name, locale := "Grace Hopper", "fr"
	set(account.ProfileChange{DisplayName: &name})
	if a := read(); a.DisplayName != name || a.Locale != na.Locale {
		t.Errorf("after the name: %q, %q; want %q, %q", a.DisplayName, a.Locale, name, na.Locale)
	}
	set(account.ProfileChange{Locale: &locale})
	if a := read(); a.DisplayName != name || a.Locale != locale {
		t.Errorf("after the locale: %q, %q; want %q, %q", a.DisplayName, a.Locale, name, locale)
	}
	set(account.ProfileChange{})
	if a := read(); a.DisplayName != name || a.Locale != locale {
		t.Errorf("after nothing: %q, %q", a.DisplayName, a.Locale)
	}

	var raw []byte
	if err := e.su.QueryRowContext(t.Context(), "SELECT display_name FROM accounts WHERE id = ?", na.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(name)) {
		t.Error("display_name is stored in the clear")
	}

	err := e.uow.Do(t.Context(), func(ctx context.Context) error {
		return e.repo.SetProfile(ctx, na.ID, account.ProfileChange{DisplayName: &name})
	})
	if !errors.Is(err, postgres.ErrLockOrder) {
		t.Errorf("without the account lock: %v, want ErrLockOrder", err)
	}
	if err := e.repo.SetProfile(t.Context(), na.ID, account.ProfileChange{DisplayName: &name}); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("outside a transaction: %v, want ErrNoTransaction", err)
	}
}
