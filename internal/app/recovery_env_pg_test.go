package app_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/password"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// The recovery tests run on the second-factor environment (newMFAEnv): its account holds a
// confirmed TOTP factor and recovery codes. The deployment has email and phone (+44); resets are
// requested by email through the client "web", links live recoveryTTL, and the per-account limit
// is 3 an hour.

const (
	recoveryTTL   = 30 * time.Minute
	recoveryPhone = "+447700900100"
)

// recoveryEnv is a Recovery on the second-factor environment.
type recoveryEnv struct {
	*mfaEnv
	limiter  *fakes.RateLimiter
	registry *identifier.Registry
	deps     app.RecoveryDeps
	opts     app.RecoveryOptions
	rec      *app.Recovery
}

// recoveryOption changes the options or the per-IP rules before the Recovery is built.
type recoveryOption func(o *app.RecoveryOptions, rules map[app.Rule]app.RateLimit)

// withStepUp turns recovery.sms_step_up on.
func withStepUp(o *app.RecoveryOptions, _ map[app.Rule]app.RateLimit) { o.SMSStepUp = true }

func newRecoveryEnv(t *testing.T, opts ...recoveryOption) *recoveryEnv {
	t.Helper()
	m := newMFAEnv(t)
	registry, err := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{
		"email": {Required: true, Verify: flow.MethodEmailLink, SignIn: true},
		"phone": {Verify: flow.MethodSMSOTP, CallingCodes: []string{"44"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	types, errs := message.NewTypes(nil)
	if errs != nil {
		t.Fatal(errs)
	}
	ids := system.UUIDv7{}
	outbox := postgres.NewOutbox(m.db, ids)
	challenges, err := app.NewChallenges(m.flows, outbox, app.NewMessages(types), m.mac, ids, m.clock, m.sms, m.metrics, rand.Reader,
		app.ChallengeRules{
			OTPLength: 6, MaxAttempts: 3, OTPTTL: 5 * time.Minute, LinkTTL: recoveryTTL,
			Windows: app.SendWindows{Short: time.Minute, Long: time.Hour}, MaxShort: 1, MaxLong: 5, Cooldown: 15 * time.Minute,
		})
	if err != nil {
		t.Fatal(err)
	}
	e := &recoveryEnv{mfaEnv: m, limiter: fakes.NewRateLimiter(), registry: registry}
	rules := map[app.Rule]app.RateLimit{}
	for _, r := range app.Rules() {
		rules[r] = app.RateLimit{Limit: 1000, Window: time.Hour}
	}
	e.opts = app.RecoveryOptions{
		Clients: map[string]bool{"web": true}, Origins: testOrigins, Via: "email", FlowTTL: recoveryTTL,
		AccountLimit: app.RateLimit{Limit: 3, Window: time.Hour},
		Password:     password.Policy{MinLength: 12, MaxLength: 128},
	}
	for _, o := range opts {
		o(&e.opts, rules)
	}
	limits, err := app.NewRateLimits(e.limiter, rules)
	if err != nil {
		t.Fatal(err)
	}
	e.deps = app.RecoveryDeps{
		UnitOfWork: m.uow, Accounts: m.accounts, Flows: m.flows, Challenges: challenges, Factors: m.factors,
		Sessions: postgres.NewSessions(m.db, m.fc), Throttles: postgres.NewSignInThrottles(m.db),
		Notices: m.deps.Notices, Outbox: outbox, Audit: m.audit, Hasher: &recoveryHasher{}, Registry: registry,
		Limits: limits, Bots: &fakes.BotDefence{}, IDs: ids, Clock: m.clock, MAC: m.mac, Rand: rand.Reader,
		Logger: slog.New(slog.NewTextHandler(m.logs, nil)),
	}
	if e.rec, err = app.NewRecovery(e.deps, e.opts); err != nil {
		t.Fatal(err)
	}
	return e
}

// errHashInTx is recoveryHasher's refusal to hash inside a transaction (G-4).
var errHashInTx = errors.New("hashed inside a transaction")

// recoveryHasher hashes to "phc:<password>", recording each call.
type recoveryHasher struct {
	app.PasswordHasher
	calls int
	inTx  func() bool // when set, a call while it reports true fails
}

func (h *recoveryHasher) Hash(_ context.Context, pw []byte) (string, string, error) {
	h.calls++
	if h.inTx != nil && h.inTx() {
		return "", "", errHashInTx
	}
	return "phc:" + string(pw), "1", nil
}

// setStatus sets the account's status, with a reason when the status needs one.
func (e *recoveryEnv) setStatus(t *testing.T, id uuid.UUID, status account.Status) {
	t.Helper()
	reason := any(nil)
	if status == account.StatusSuspended || status == account.StatusBanned {
		reason = "admin_action"
	}
	e.exec(t, "UPDATE accounts SET status = ?, status_reason = ? WHERE id = ?", string(status), reason, id)
}

// request asks for a reset of value through "web".
func (e *recoveryEnv) request(t *testing.T, value string) error {
	t.Helper()
	return e.rec.Request(t.Context(), app.RequestReset{ClientID: "web", Value: value, IP: mfaIP})
}

// addPhone gives the account a current phone, verified when verified.
func (e *recoveryEnv) addPhone(t *testing.T, id uuid.UUID, value string, verified bool) uuid.UUID {
	t.Helper()
	pid := system.UUIDv7{}.New()
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, id); err != nil {
			return err
		}
		return e.repo.AddIdentifier(ctx, id, account.NewIdentifier{ID: pid, Type: "phone", Value: value, Verified: verified})
	})
	return pid
}

// resetFlows returns the account's password_reset flows, oldest first, with whether each is open.
func (e *recoveryEnv) resetFlows(t *testing.T, id uuid.UUID) []bool {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(), `SELECT completed_at IS NULL AND cancelled_at IS NULL
		FROM flows WHERE account_id = ? AND kind = 'password_reset' ORDER BY created_at, id`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []bool
	for rows.Next() {
		var open bool
		if err := rows.Scan(&open); err != nil {
			t.Fatal(err)
		}
		out = append(out, open)
	}
	return out
}

// deliveries returns the stored delivery requests of message type typ, oldest first.
func (e *recoveryEnv) deliveries(t *testing.T, typ string) []map[string]any {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(),
		"SELECT body FROM outbox WHERE destination = 'delivery' AND body->>'type' = ? ORDER BY id", typ)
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
		var b map[string]any
		if err := json.Unmarshal(body, &b); err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// linkToken reads the open link token of the delivery request req from its challenge, as the
// resolver would.
func (e *recoveryEnv) linkToken(t *testing.T, req map[string]any) flow.Secret {
	t.Helper()
	ref, _ := req["variables"].(map[string]any)["link"].(string)
	id, err := uuid.Parse(strings.TrimPrefix(ref, "auth1:link:"))
	if err != nil {
		t.Fatalf("link reference %q", ref)
	}
	return e.challengeSecret(t, id)
}

// stepUpCode reads the code of the open reset_step_up challenge.
func (e *recoveryEnv) stepUpCode(t *testing.T) flow.Secret {
	t.Helper()
	var id uuid.UUID
	if err := e.su.QueryRowContext(t.Context(),
		"SELECT id FROM challenges WHERE purpose = 'reset_step_up' AND closed_at IS NULL").Scan(&id); err != nil {
		t.Fatal(err)
	}
	return e.challengeSecret(t, id)
}

// challengeSecret reads the open challenge id's secret, decrypted, under the locks it needs.
func (e *recoveryEnv) challengeSecret(t *testing.T, id uuid.UUID) flow.Secret {
	t.Helper()
	var (
		f      flow.Flow
		secret flow.Secret
	)
	if err := e.su.QueryRowContext(t.Context(), `SELECT f.id, f.account_id, f.handle_hash FROM challenges c
		JOIN flows f ON f.id = c.flow_id WHERE c.id = ?`, id).Scan(&f.ID, &f.AccountID, &f.HandleHash); err != nil {
		t.Fatal(err)
	}
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, f.AccountID); err != nil {
			return err
		}
		if _, err := e.flows.LockFlow(ctx, f); err != nil {
			return err
		}
		if _, err := e.flows.LockChallenges(ctx, f.ID); err != nil {
			return err
		}
		var err error
		secret, err = e.flows.ChallengeSecret(ctx, id)
		return err
	})
	return secret
}

// link requests a reset of email and returns the token of the link sent.
func (e *recoveryEnv) link(t *testing.T, email string) flow.Secret {
	t.Helper()
	before := len(e.deliveries(t, "auth.password_reset_link"))
	if err := e.request(t, email); err != nil {
		t.Fatal(err)
	}
	reqs := e.deliveries(t, "auth.password_reset_link")
	if len(reqs) != before+1 {
		t.Fatalf("%d reset links written, want %d", len(reqs), before+1)
	}
	return e.linkToken(t, reqs[len(reqs)-1])
}

// start opens the reset link token.
func (e *recoveryEnv) start(t *testing.T, token flow.Secret) (app.ResetStarted, error) {
	t.Helper()
	return e.rec.Start(t.Context(), app.StartReset{Token: token, IP: mfaIP})
}

// complete completes the reset flowID with the token, the new password and the proof given.
func (e *recoveryEnv) complete(t *testing.T, flowID uuid.UUID, token flow.Secret, pw string, factor app.SecondFactorValue, code flow.Secret) error {
	t.Helper()
	return e.rec.Complete(t.Context(), app.CompleteReset{FlowID: flowID, Token: token, NewPassword: []byte(pw),
		Factor: factor, Code: code, IP: mfaIP})
}

// started requests and starts a reset of email, returning the token and what start answered.
func (e *recoveryEnv) started(t *testing.T, email string) (flow.Secret, app.ResetStarted) {
	t.Helper()
	token := e.link(t, email)
	s, err := e.start(t, token)
	if err != nil {
		t.Fatal(err)
	}
	return token, s
}

// addSession gives the account a live session and returns its refresh token's hash.
func (e *recoveryEnv) addSession(t *testing.T, id uuid.UUID) []byte {
	t.Helper()
	ids := system.UUIDv7{}
	hash := ids.New()
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, id); err != nil {
			return err
		}
		return e.deps.Sessions.Create(ctx, session.NewSession{ID: ids.New(), AccountID: id, ClientID: "web",
			AMR: []string{"pwd", "otp", "mfa"}, AuthTime: e.clock.Now(), IdleTTL: time.Hour, AbsoluteTTL: 24 * time.Hour}, hash[:])
	})
	return hash[:]
}

// session reads the session of the refresh token hash.
func (e *recoveryEnv) session(t *testing.T, hash []byte) session.Session {
	t.Helper()
	var s session.Session
	e.do(t, func(ctx context.Context) error {
		var err error
		_, s, err = e.deps.Sessions.FindToken(ctx, hash, time.Minute)
		return err
	})
	return s
}

// count runs the counting query as superuser.
func (e *recoveryEnv) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// passwordHash reads the account's stored password hash.
func (e *recoveryEnv) passwordHash(t *testing.T, id uuid.UUID) string {
	t.Helper()
	pc, err := e.repo.PasswordCredential(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return pc.Hash
}
