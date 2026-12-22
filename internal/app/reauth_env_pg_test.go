package app_test

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// The tests of the sensitive operations run on the enrolment environment: accountID holds a
// confirmed TOTP factor and recovery codes, plainID none. testAction is the audit action the
// tests of the component itself reauthenticate for.
const testAction = "test.operation"

// countingHasher verifies and hashes to "phc:<password>", so no Argon2id runs, and counts the
// calls that would. A call while inTx reports true fails (G-4); err, when set, fails every call.
type countingHasher struct {
	mu                    sync.Mutex
	verify, dummy, hashed int
	inTx                  func() bool
	err                   error
}

func (h *countingHasher) call(n *int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	*n++
	if h.inTx != nil && h.inTx() {
		return errHashInTx
	}
	return h.err
}

func (h *countingHasher) Verify(_ context.Context, phc, _ string, pw []byte) (bool, bool, error) {
	if err := h.call(&h.verify); err != nil {
		return false, false, err
	}
	return phc == "phc:"+string(pw), false, nil
}

func (h *countingHasher) VerifyDummy(context.Context, []byte) (bool, error) {
	return false, h.call(&h.dummy)
}

func (h *countingHasher) Hash(_ context.Context, pw []byte) (string, string, error) {
	if err := h.call(&h.hashed); err != nil {
		return "", "", err
	}
	return "phc:" + string(pw), "1", nil
}

// runs is how many Argon2id runs the calls so far stand for.
func (h *countingHasher) runs() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.verify + h.dummy + h.hashed
}

type reauthEnv struct {
	*enrolEnv
	hasher   *countingHasher
	sessions *postgres.Sessions
	rdeps    app.ReauthDeps
	ropts    app.ReauthOptions
	reauth   *app.Reauthentication
}

func newReauthEnv(t *testing.T) *reauthEnv {
	t.Helper()
	e := &reauthEnv{enrolEnv: newEnrolEnv(t)}
	open := &txTracker{UnitOfWork: e.uow}
	e.hasher = &countingHasher{inTx: func() bool { return open.open.Load() > 0 }}
	e.sessions = postgres.NewSessions(e.db, e.fc)
	e.rdeps = app.ReauthDeps{UnitOfWork: open, Accounts: e.accounts, Sessions: e.sessions,
		Throttles: e.deps.Throttles, Factors: e.factors, Audit: e.audit, Hasher: e.hasher, Limits: e.deps.Limits,
		Logger: slog.New(slog.NewTextHandler(e.logs, nil))}
	e.ropts = app.ReauthOptions{Origins: testOrigins, Throttle: e.opts.Throttle}
	var err error
	if e.reauth, err = app.NewReauthentication(e.rdeps, e.ropts); err != nil {
		t.Fatal(err)
	}
	return e
}

// open gives the account a live session on client, signed in on device (nil: a native client's).
func (e *reauthEnv) open(t *testing.T, id uuid.UUID, client string, device *uuid.UUID) app.CurrentSession {
	t.Helper()
	ids := system.UUIDv7{}
	cur := app.CurrentSession{AccountID: id, SessionID: ids.New(), ClientID: client}
	hash := ids.New()
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, id); err != nil {
			return err
		}
		return e.sessions.Create(ctx, session.NewSession{ID: cur.SessionID, AccountID: id, ClientID: client,
			AMR: []string{"pwd"}, AuthTime: e.clock.Now(), DeviceID: device, IdleTTL: time.Hour, AbsoluteTTL: 24 * time.Hour}, hash[:])
	})
	return cur
}

// browser is open on web with a device of its own, whose bucket it returns too.
func (e *reauthEnv) browser(t *testing.T, id uuid.UUID) (app.CurrentSession, account.Bucket) {
	t.Helper()
	d := system.UUIDv7{}.New()
	return e.open(t, id, "web", &d), account.DeviceBucket(d)
}

// proof is the password with an optional second factor.
func proof(pw string, factor ...app.SecondFactorValue) app.ReauthProof {
	p := app.ReauthProof{CurrentPassword: flow.Secret(pw)}
	if len(factor) > 0 {
		p.SecondFactor = &factor[0]
	}
	return p
}

// run reauthenticates cur with p and reports whether the operation ran.
func (e *reauthEnv) run(t *testing.T, cur app.CurrentSession, p app.ReauthProof) (ran bool, err error) {
	t.Helper()
	passed, err := e.reauth.Password(t.Context(), app.ReauthRequest{Current: cur, Proof: p,
		Meta: app.RequestMeta{IP: mfaIP}, Action: testAction})
	if err != nil {
		return false, err
	}
	err = e.reauth.Do(t.Context(), passed, func(ctx context.Context, in app.Reauthenticated) (answer, err error) {
		ran = true
		return nil, e.audit.Write(ctx, in.Entry)
	})
	return ran, err
}

// failures reads the account's factor_failures.
func (e *reauthEnv) failures(t *testing.T, id uuid.UUID) int {
	t.Helper()
	return e.count(t, "SELECT factor_failures FROM accounts WHERE id = ?", id)
}

// bucketFailures reads the failures counted in the account's bucket, 0 without a row.
func (e *reauthEnv) bucketFailures(t *testing.T, id uuid.UUID, b account.Bucket) int {
	t.Helper()
	return e.count(t, "SELECT coalesce(max(failures), 0) FROM sign_in_throttles WHERE account_id = ? AND bucket = ?", id, string(b))
}

// count runs the counting query as superuser.
func (e *reauthEnv) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
