package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/sync/errgroup"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/crypto/argon2id"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

const (
	// seedConns is how many transactions seed at once.
	seedConns = 8
	// maxHolders is how many accounts the sessions of one run are spread over at most.
	maxHolders = 500
)

// person is an account that k6 signs in to.
type person struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// seeder writes accounts and sessions through auth1's own repositories, so that they are what auth1
// would have written: registering as many through the API would meet the limits and cost a hash each.
type seeder struct {
	cfg     *config.Config
	db      *bun.DB
	uow     *postgres.UnitOfWork
	repo    *postgres.Accounts
	store   *postgres.Sessions
	hasher  *argon2id.Hasher
	peppers *crypto.Keyring
	ids     system.UUIDv7
	made    int // accounts, for the next address
}

// newSeeder returns a seeder for the database of the DSN in the file dsn. cfg is the configuration auth1
// runs with, whose Argon2id parameters the seeded hashes have; secrets the directory auth1 has as /secrets.
func newSeeder(cfg *config.Config, secrets, dsn string) (*seeder, error) {
	fields, err := crypto.LoadKeyring(filepath.Join(secrets, "fields", "keyring.yaml"), crypto.StateDecrypt)
	if err != nil {
		return nil, err
	}
	key, err := crypto.LoadKeyFile(filepath.Join(secrets, "fields", "bidx.key"))
	if err != nil {
		return nil, err
	}
	bidx, err := crypto.NewBlindIndex(key)
	if err != nil {
		return nil, err
	}
	s := &seeder{cfg: cfg}
	if s.peppers, err = loadPeppers(secrets); err != nil {
		return nil, err
	}
	if s.hasher, err = newHasher(cfg.Passwords.Argon2, s.peppers); err != nil {
		return nil, err
	}
	const wait = time.Minute
	if s.db, err = postgres.Open(config.Database{DSNFile: config.NewSecretFile(dsn), MaxConns: seedConns, AcquireTimeout: wait},
		config.EnvDevelopment); err != nil {
		return nil, err
	}
	fc := crypto.NewFieldCrypto(fields)
	s.uow = postgres.NewUnitOfWork(s.db, wait, noop.NewTracerProvider())
	s.repo, s.store = postgres.NewAccounts(s.db, fc, bidx), postgres.NewSessions(s.db, fc)
	return s, nil
}

// Close closes the connections.
func (s *seeder) Close() error { return s.db.Close() }

func loadPeppers(secrets string) (*crypto.Keyring, error) {
	return crypto.LoadKeyring(filepath.Join(secrets, "pepper", "keyring.yaml"), crypto.StateVerify)
}

// newHasher returns auth1's hasher with the parameters in a.
func newHasher(a config.Argon2, peppers crypto.KeyringSource) (*argon2id.Hasher, error) {
	return argon2id.New(argon2id.Options{
		Params: argon2id.Params{
			MemoryKiB:   uint32(a.Memory / config.KiB), //nolint:gosec // checkArgon2 and the configuration bound it
			Iterations:  uint32(a.Iterations),          //nolint:gosec // as above
			Parallelism: uint8(a.Parallelism),          //nolint:gosec // as above
		},
		MaxConcurrent: a.MaxConcurrent, QueueTimeout: time.Hour, Peppers: peppers,
	})
}

// accounts creates n active accounts, each with a verified address, the client's role and a password. They
// share one password and its hash: a stored hash is bound to no account, checking it costs the same as
// checking one of their own, and it has the parameters of cfg, so that no sign-in hashes again.
func (s *seeder) accounts(ctx context.Context, n int) ([]person, error) {
	password, err := random()
	if err != nil {
		return nil, err
	}
	_, people, err := s.create(ctx, n, password)
	if err != nil {
		return nil, fmt.Errorf("seed %d accounts: %w", n, err)
	}
	return people, nil
}

// sessions creates n live sessions, over accounts of their own, and returns the refresh token of each.
// They are what a sign-in by password leaves.
func (s *seeder) sessions(ctx context.Context, n int) ([]string, error) {
	if n == 0 {
		return []string{}, nil
	}
	password, err := random()
	if err != nil {
		return nil, err
	}
	holders, _, err := s.create(ctx, min(n, maxHolders), password)
	if err != nil {
		return nil, fmt.Errorf("seed the holders of %d sessions: %w", n, err)
	}
	tokens := make([]string, n)
	err = s.each(ctx, len(holders), func(ctx context.Context, h int) error {
		if _, err := s.repo.GetForUpdate(ctx, holders[h]); err != nil {
			return err
		}
		for i := h; i < n; i += len(holders) {
			token, err := random()
			if err != nil {
				return err
			}
			if err := s.store.Create(ctx, session.NewSession{
				ID: s.ids.New(), AccountID: holders[h], ClientID: s.cfg.Clients[0].ID, AMR: []string{"pwd"},
				AuthTime: system.Clock{}.Now(), UserAgent: "auth1-load",
				IdleTTL: s.cfg.Tokens.RefreshIdleTTL, AbsoluteTTL: s.cfg.Tokens.RefreshAbsoluteTTL,
			}, crypto.SHA256([]byte(token))); err != nil {
				return err
			}
			tokens[i] = token
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("seed %d sessions: %w", n, err)
	}
	return tokens, nil
}

// create creates n active accounts with the password.
func (s *seeder) create(ctx context.Context, n int, password string) ([]uuid.UUID, []person, error) {
	hash, kid, err := s.hasher.Hash(ctx, []byte(password))
	if err != nil {
		return nil, nil, err
	}
	first := s.made
	s.made += n
	ids, people := make([]uuid.UUID, n), make([]person, n)
	err = s.each(ctx, n, func(ctx context.Context, i int) error {
		ids[i] = s.ids.New()
		people[i] = person{Email: fmt.Sprintf("load-%07d@example.org", first+i), Password: password}
		if err := s.repo.Create(ctx, account.NewAccount{
			ID: ids[i], DisplayName: "Load Test", Locale: "en", RegisteredVia: s.cfg.Clients[0].ID,
			Identifiers: []account.NewIdentifier{{ID: s.ids.New(), Type: "email", Value: people[i].Email, Verified: true}},
			Password:    &account.PasswordCredential{Hash: hash, PepperKID: kid},
			Roles:       s.cfg.Clients[0].DefaultRoles,
		}); err != nil {
			return err
		}
		return s.repo.Activate(ctx, ids[i])
	})
	return ids, people, err
}

// each runs fn for 0 to n-1, each in a transaction of its own, several at once.
func (s *seeder) each(ctx context.Context, n int, fn func(context.Context, int) error) error {
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(seedConns)
	for i := range n {
		g.Go(func() error {
			return s.uow.Do(ctx, func(ctx context.Context) error { return fn(ctx, i) })
		})
	}
	return g.Wait()
}

// random returns 32 random bytes as auth1 writes a refresh token.
func random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
