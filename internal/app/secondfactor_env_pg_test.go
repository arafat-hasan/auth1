package app_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// The second-factor tests run on a migrated database, as auth1_app, with the real repositories
// and a fake clock near the wall time: TOTP codes follow the fake clock, while the stored times
// are the database's now(). The account is active, holds the verified email mfaEmail, the
// password mfaPassword, the role member, a TOTP factor on the RFC 6238 test key confirmed ten
// steps back, and the recovery codes mfaCodes.

const (
	mfaEmail    = "mfa@example.org"
	mfaPassword = "correct horse battery staple"
)

// mfaSecret is the RFC 6238 Appendix B SHA-1 key.
var mfaSecret = []byte("12345678901234567890")

// mfaCodes are the account's recovery codes, as shown.
var mfaCodes = []string{"ABCDE-FGH01", "ABCDE-FGH02", "ABCDE-FGH03"}

var mfaIP = netip.MustParseAddr("203.0.113.9")

// mfaHasher verifies "phc:<password>", so no Argon2id runs.
type mfaHasher struct{ app.PasswordHasher }

func (mfaHasher) Verify(_ context.Context, phc, _ string, pw []byte) (bool, bool, error) {
	return phc == "phc:"+string(pw), false, nil
}

func (mfaHasher) VerifyDummy(context.Context, []byte) (bool, error) { return false, nil }

// syncAccess is fakeAccess safe for concurrent sign-ins.
type syncAccess struct {
	mu sync.Mutex
	fakeAccess
}

func (s *syncAccess) Issue(g app.AccessGrant) (app.AccessToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fakeAccess.Issue(g)
}

// lockCounter counts the account locks the use case takes; before, if set, runs first.
type lockCounter struct {
	app.Accounts
	mu     sync.Mutex
	locks  int
	before func()
}

func (l *lockCounter) GetForUpdate(ctx context.Context, id uuid.UUID) (account.Account, error) {
	l.mu.Lock()
	l.locks++
	before := l.before
	l.mu.Unlock()
	if before != nil {
		before()
	}
	return l.Accounts.GetForUpdate(ctx, id)
}

func (l *lockCounter) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.locks
}

type mfaEnv struct {
	db, su    *bun.DB
	fc        *crypto.FieldCrypto
	bidx      *crypto.BlindIndex
	mac       *crypto.MAC
	repo      *postgres.Accounts
	accounts  *lockCounter
	flows     *postgres.Flows
	uow       *postgres.UnitOfWork
	clock     *fakes.Clock
	limiter   *fakes.RateLimiter
	sms       *testBudget
	audit     *postgres.Audit
	deps      app.SignInDeps
	opts      app.SignInOptions
	sfDeps    app.SecondFactorDeps
	sfOpts    app.SecondFactorOptions
	factors   *app.SecondFactor
	signIn    *app.SignIn
	logs      *syncBuffer
	metrics   *fakes.Metrics
	accountID uuid.UUID
}

func newMFAEnv(t *testing.T) *mfaEnv {
	t.Helper()
	dsn := pgtest.DSN(t)
	db := openDB(t, pgtest.As(t, dsn, pgtest.App))
	ring, err := crypto.ParseKeyring(
		fmt.Appendf(nil, "keys:\n  - {id: 1, key: %q, state: active}\n", randomKey(t)), crypto.StateDecrypt)
	if err != nil {
		t.Fatal(err)
	}
	key := func() crypto.Key {
		k, err := crypto.ParseKey([]byte(randomKey(t)))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	bidx, err := crypto.NewBlindIndex(key())
	if err != nil {
		t.Fatal(err)
	}
	mac, err := crypto.NewMAC(key())
	if err != nil {
		t.Fatal(err)
	}
	fc := crypto.NewFieldCrypto(ring)
	types, errs := message.NewTypes(nil)
	if errs != nil {
		t.Fatal(errs)
	}
	registry, err := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{
		"email": {Required: true, Verify: flow.MethodEmailCode, SignIn: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := fakes.NewMetrics()
	e := &mfaEnv{db: db, su: openDB(t, dsn), fc: fc, bidx: bidx, mac: mac, repo: postgres.NewAccounts(db, fc, bidx),
		flows: postgres.NewFlows(db, fc, bidx, m), uow: postgres.NewUnitOfWork(db, 5*time.Second, noop.NewTracerProvider()),
		clock: fakes.NewClock(time.Now()), limiter: fakes.NewRateLimiter(), audit: postgres.NewAudit(db), logs: &syncBuffer{}, metrics: m,
		sms: &testBudget{SMSBudget: postgres.NewSMSBudget(db, smsLimit)}}
	e.accounts = &lockCounter{Accounts: e.repo}
	rules := map[app.Rule]app.RateLimit{}
	for _, r := range app.Rules() {
		rules[r] = app.RateLimit{Limit: 1000, Window: time.Hour}
	}
	limits, err := app.NewRateLimits(e.limiter, rules)
	if err != nil {
		t.Fatal(err)
	}
	ids := system.UUIDv7{}
	devices, err := app.NewDeviceCookies(hmacDevice("device key"), e.clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	notices, err := app.NewNotices(e.repo, postgres.NewOutbox(db, ids), app.NewMessages(types), registry, e.clock,
		e.sms, app.NoticeOptions{RetiredAddressWindow: window})
	if err != nil {
		t.Fatal(err)
	}
	e.sfDeps = app.SecondFactorDeps{UnitOfWork: e.uow, Accounts: e.accounts, Flows: e.flows, MAC: mac,
		Notices: notices, Metrics: e.metrics, Clock: e.clock}
	e.sfOpts = app.SecondFactorOptions{SkewSteps: 1, AttemptsPerFlow: 5,
		Limit: account.FactorLimit{Limit: 10, Window: time.Hour}}
	if e.factors, err = app.NewSecondFactor(e.sfDeps, e.sfOpts); err != nil {
		t.Fatal(err)
	}
	e.deps = app.SignInDeps{
		UnitOfWork: e.uow, Accounts: e.accounts, Flows: e.flows, Sessions: postgres.NewSessions(db, fc),
		Throttles: postgres.NewSignInThrottles(db), Notices: notices, Audit: e.audit, Hasher: mfaHasher{},
		Registry: registry, Limits: limits, Bots: &fakes.BotDefence{}, Access: &syncAccess{}, Devices: devices, IDs: ids, Clock: e.clock,
		Rand: rand.Reader, Logger: slog.New(slog.NewTextHandler(e.logs, nil)), Factors: e.factors,
		Challenges: challengesOn(t, e, e.flows, challengeRules), MAC: mac, Metrics: e.metrics,
	}
	e.opts = app.SignInOptions{
		Clients: signInClients, Origins: testOrigins, FlowTTL: 10 * time.Minute, IdleTTL: 168 * time.Hour, AbsoluteTTL: 720 * time.Hour,
		KnownDeviceWindow: 90 * 24 * time.Hour, RestrictedSignIn: true,
		Throttle: account.ThrottlePolicy{Threshold: 5, FirstDelay: time.Second, MaxDelay: 15 * time.Minute},
	}
	if e.signIn, err = app.NewSignIn(e.deps, e.opts); err != nil {
		t.Fatal(err)
	}
	e.accountID = e.newAccount(t, mfaEmail, true)
	return e
}

// newAccount stores an active account with a verified email, the password and the role member;
// with totp, a TOTP factor on mfaSecret confirmed ten steps back and the recovery codes mfaCodes.
func (e *mfaEnv) newAccount(t *testing.T, email string, totp bool) uuid.UUID {
	t.Helper()
	ids := system.UUIDv7{}
	id := ids.New()
	e.do(t, func(ctx context.Context) error {
		return e.repo.Create(ctx, account.NewAccount{
			ID: id, DisplayName: "Ada", Locale: "en-GB", RegisteredVia: "web",
			Identifiers: []account.NewIdentifier{{ID: ids.New(), Type: "email", Value: email}},
			Password:    &account.PasswordCredential{Hash: "phc:" + mfaPassword, PepperKID: "1"},
			Roles:       []string{"member"}, GrantedBy: "system",
		})
	})
	e.exec(t, "UPDATE identifiers SET verified_at = now() WHERE account_id = ?", id)
	e.exec(t, "UPDATE accounts SET status = 'active', status_changed_at = now() WHERE id = ?", id)
	if !totp {
		return id
	}
	ctx := t.Context()
	if ok, err := e.repo.StartTOTP(ctx, id, mfaSecret); err != nil || !ok {
		t.Fatalf("StartTOTP = %v, %v", ok, err)
	}
	if ok, err := e.repo.ConfirmTOTP(ctx, id, mfa.Step(e.clock.Now())-10); err != nil || !ok {
		t.Fatalf("ConfirmTOTP = %v, %v", ok, err)
	}
	codes := make([]account.RecoveryCode, len(mfaCodes))
	for i, c := range mfaCodes {
		n, ok := mfa.NormaliseRecoveryCode([]byte(c))
		if !ok {
			t.Fatalf("recovery code %q", c)
		}
		codes[i] = account.RecoveryCode{ID: ids.New(), MAC: e.mac.RecoveryCode(id, n)}
	}
	e.do(t, func(ctx context.Context) error { return e.repo.ReplaceRecoveryCodes(ctx, id, ids.New(), codes) })
	return id
}

func (e *mfaEnv) do(t *testing.T, fn func(ctx context.Context) error) {
	t.Helper()
	if err := e.uow.Do(t.Context(), fn); err != nil {
		t.Fatal(err)
	}
}

func (e *mfaEnv) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := e.su.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

// totpAt is the TOTP code of step s.
func totpAt(s int64) flow.Secret { return fmt.Appendf(nil, "%06d", mfa.Code(mfaSecret, s, 6)) }

// totpNow is the TOTP code of the fake clock's step.
func (e *mfaEnv) totpNow() flow.Secret { return totpAt(mfa.Step(e.clock.Now())) }

// version returns the account's version, read as superuser.
func (e *mfaEnv) version(t *testing.T, id uuid.UUID) int64 {
	t.Helper()
	var v int64
	if err := e.su.QueryRowContext(t.Context(), "SELECT version FROM accounts WHERE id = ?", id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// notices returns the variables of the stored notices of purpose, oldest first.
func (e *mfaEnv) notices(t *testing.T, purpose message.Purpose) []map[string]any {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(),
		"SELECT body FROM outbox WHERE body->>'type' = ? ORDER BY id", "auth."+string(purpose))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		var b struct {
			Variables map[string]any `json:"variables"`
		}
		if err := json.Unmarshal(body, &b); err != nil {
			t.Fatal(err)
		}
		out = append(out, b.Variables)
	}
	return out
}

// verify runs SecondFactor.Verify under the account lock, committing what it wrote.
func (e *mfaEnv) verify(t *testing.T, id uuid.UUID, v app.SecondFactorValue) (flow.SecondFactor, bool) {
	t.Helper()
	var (
		kind flow.SecondFactor
		ok   bool
	)
	e.do(t, func(ctx context.Context) error {
		a, err := e.repo.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		var p app.FactorPassed
		if p, ok, err = e.factors.Verify(ctx, a, v); err != nil || !ok {
			return err
		}
		kind = p.Kind
		_, err = e.factors.NotifyUsed(ctx, a, p)
		return err
	})
	return kind, ok
}
