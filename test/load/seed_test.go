package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/crypto/argon2id"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// TestSeed: the seeded accounts sign in at the cost of one hash, and the seeded tokens refresh.
func TestSeed(t *testing.T) {
	t.Parallel()
	cfg, err := config.Load(stackConfig(repoRoot()), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Little memory keeps the test short; what matters is that the seed follows the configuration.
	cfg.Passwords.Argon2.Memory = 19 * config.MiB
	dsn := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(dsn, []byte(pgtest.As(t, pgtest.DSN(t), pgtest.App)), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := newSeeder(cfg, exampleSecrets(repoRoot()), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	people, err := s.accounts(t.Context(), 12)
	if err != nil {
		t.Fatal(err)
	}
	if len(people) != 12 {
		t.Fatalf("%d accounts, want 12", len(people))
	}
	stronger := cfg.Passwords.Argon2
	stronger.Iterations++
	other, err := newHasher(stronger, s.peppers)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []person{people[0], people[11]} {
		id, err := s.repo.FindVerified(t.Context(), "email", p.Email)
		if err != nil {
			t.Fatalf("the verified address of %s: %v", p.Email, err)
		}
		a, err := s.repo.Get(t.Context(), id.AccountID)
		if err != nil || a.Status != account.StatusActive {
			t.Errorf("account %s is %q (%v), want active", p.Email, a.Status, err)
		}
		roles, err := s.repo.Roles(t.Context(), id.AccountID)
		if err != nil || len(roles) != 1 || roles[0].Name != "user" {
			t.Errorf("roles = %v, %v; want the client's", roles, err)
		}
		c, err := s.repo.PasswordCredential(t.Context(), id.AccountID)
		if err != nil {
			t.Fatal(err)
		}
		verify := func(name string, h *argon2id.Hasher, rehash bool) {
			if ok, again, err := h.Verify(t.Context(), c.Hash, c.PepperKID, []byte(p.Password)); err != nil || !ok || again != rehash {
				t.Errorf("%s: verified %v, rehash %v, %v; want verified, rehash %v", name, ok, again, err, rehash)
			}
		}
		verify("under the parameters measured", s.hasher, false)
		verify("under others", other, true)
	}

	tokens, err := s.sessions(t.Context(), 30)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, token := range tokens {
		seen[token] = true
	}
	if len(seen) != 30 {
		t.Fatalf("%d different tokens, want 30", len(seen))
	}
	hash, next := crypto.SHA256([]byte(tokens[29])), session.Secret("next")
	if err := s.uow.Do(t.Context(), func(ctx context.Context) error {
		token, found, err := s.store.FindToken(ctx, hash, 10*time.Second)
		if err != nil {
			return err
		}
		if !token.Current() || !found.Live || found.ClientID != "web" || len(found.AMR) != 1 || found.AMR[0] != "pwd" {
			t.Errorf("token current %v, session %+v; want a live one of the client, by password", token.Current(), found)
		}
		ok, err := s.store.Rotate(ctx, found.ID, hash, crypto.SHA256(next), next, time.Hour)
		if !ok {
			t.Error("the token did not rotate")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// A later run has sessions of its own.
	more, err := s.sessions(t.Context(), 5)
	if err != nil || len(more) != 5 || seen[more[0]] {
		t.Errorf("a second seeding: %d tokens, %v", len(more), err)
	}
}
