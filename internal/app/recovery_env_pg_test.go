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
	challenges, err := app.NewChallenges(m.flows, outbox, app.NewMessages(types), m.mac, ids, m.clock, rand.Reader,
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
		Clients: map[string]bool{"web": true}, Via: "email", FlowTTL: recoveryTTL,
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
		Limits: limits, IDs: ids, Clock: m.clock, MAC: m.mac, Rand: rand.Reader,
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
	var secret flow.Secret
	e.do(t, func(ctx context.Context) error {
		var fid uuid.UUID
		if err := e.su.QueryRowContext(ctx, "SELECT flow_id FROM challenges WHERE id = ?", id).Scan(&fid); err != nil {
			return err
		}
		var acc uuid.UUID
		if err := e.su.QueryRowContext(ctx, "SELECT account_id FROM flows WHERE id = ?", fid).Scan(&acc); err != nil {
			return err
		}
		var hh []byte
		if err := e.su.QueryRowContext(ctx, "SELECT handle_hash FROM flows WHERE id = ?", fid).Scan(&hh); err != nil {
			return err
		}
		if _, err := e.repo.GetForUpdate(ctx, acc); err != nil {
			return err
		}
		if _, err := e.flows.LockFlow(ctx, flow.Flow{ID: fid, AccountID: acc, HandleHash: hh}); err != nil {
			return err
		}
		if _, err := e.flows.LockChallenges(ctx, fid); err != nil {
			return err
		}
		s, err := e.flows.ChallengeSecret(ctx, id)
		secret = s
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
