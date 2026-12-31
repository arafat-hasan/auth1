package app

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// ChallengeRules are the configured limits of the challenges a flow opens and sends (TDD-02 §2,
// TDD-07 §5): the OTP's length and tries, how long a code and a link live, the per-address send
// limits (L-7): at most MaxShort sends in Windows.Short and MaxLong in Windows.Long, and the pause
// after a challenge's attempts run out (L-9). Windows.Short is also the earliest resend of one
// challenge (otp.resend_after).
type ChallengeRules struct {
	OTPLength   int
	MaxAttempts int
	OTPTTL      time.Duration
	LinkTTL     time.Duration
	Windows     SendWindows
	MaxShort    int
	MaxLong     int
	Cooldown    time.Duration
}

// check returns what is wrong with r, or nil.
func (r ChallengeRules) check() error {
	var errs []error
	if r.OTPLength < flow.MinOTPLength {
		errs = append(errs, fmt.Errorf("OTP length %d is below %d", r.OTPLength, flow.MinOTPLength))
	}
	if r.MaxAttempts < 1 {
		errs = append(errs, fmt.Errorf("max attempts %d is below 1", r.MaxAttempts))
	}
	if r.OTPTTL <= 0 || r.LinkTTL <= 0 {
		errs = append(errs, errors.New("code and link lifetimes must be above 0"))
	}
	if r.Windows.Short <= 0 || r.Windows.Short > r.Windows.Long {
		errs = append(errs, errors.New("the short send window must be above 0 and not longer than the long one"))
	}
	if r.MaxShort < 1 || r.MaxLong < r.MaxShort {
		errs = append(errs, fmt.Errorf("sends per window %d / %d: want 1 or more, the long at least the short", r.MaxShort, r.MaxLong))
	}
	if r.Cooldown < 0 {
		errs = append(errs, errors.New("the cooldown must not be negative"))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("challenge rules: %w", err)
	}
	return nil
}

// Challenges opens and sends the challenges of a flow (TDD-02 §2.2–§2.4), shared by the flow
// families. Every method runs inside the caller's UnitOfWork.Do, with the flow locked or opened in
// it (OpenVerification) and the challenge locked or opened in it (Send), in the order of G-5.
type Challenges struct {
	flows Flows
	out   OutboxWriter
	msgs  *Messages
	mac   MAC
	ids   IDGenerator
	clock Clock
	sms   SMSBudget
	count Metrics
	rand  io.Reader
	rules ChallengeRules
}

// NewChallenges returns the component, or an error when a dependency is missing or rules are not usable. rand is
// crypto/rand.Reader outside tests.
func NewChallenges(flows Flows, out OutboxWriter, msgs *Messages, mac MAC, ids IDGenerator, clock Clock,
	sms SMSBudget, metrics Metrics, rand io.Reader, rules ChallengeRules,
) (*Challenges, error) {
	if err := rules.check(); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"Flows", flows == nil}, {"OutboxWriter", out == nil}, {"Messages", msgs == nil}, {"MAC", mac == nil},
		{"IDGenerator", ids == nil}, {"Clock", clock == nil}, {"SMSBudget", sms == nil}, {"Metrics", metrics == nil}, {"rand", rand == nil},
	} {
		if f.nil {
			return nil, fmt.Errorf("challenges: missing %s", f.name)
		}
	}
	return &Challenges{flows: flows, out: out, msgs: msgs, mac: mac, ids: ids, clock: clock, sms: sms, count: metrics, rand: rand, rules: rules}, nil
}

// LinkTTL returns how long a link challenge stays open (ChallengeRules.LinkTTL).
func (c *Challenges) LinkTTL() time.Duration { return c.rules.LinkTTL }

// OTPTTL returns how long a code stays usable (ChallengeRules.OTPTTL).
func (c *Challenges) OTPTTL() time.Duration { return c.rules.OTPTTL }

// ResendRules returns the per-challenge resend rules (TDD-02 §2.4): the short send window as the
// earliest resend, and the cooldown.
func (c *Challenges) ResendRules() flow.ResendRules {
	return flow.ResendRules{ResendAfter: c.rules.Windows.Short, Cooldown: c.rules.Cooldown}
}

// OpenVerification opens a verify_identifier challenge on the identifier id in the flow, sent by
// method m: a fresh OTP for a code method, stored as its MAC bound to the challenge, or a fresh
// link token for email_link, stored as its SHA-256. The flow must be locked. The record returned
// is the challenge as opened, never sent.
func (c *Challenges) OpenVerification(ctx context.Context, flowID uuid.UUID, id account.Identifier, m flow.Method) (flow.ChallengeRecord, error) {
	return c.open(ctx, flow.PurposeVerifyIdentifier, flowID, id, m)
}

// OpenResume is OpenVerification for a resume challenge (TDD-02 §4).
func (c *Challenges) OpenResume(ctx context.Context, flowID uuid.UUID, id account.Identifier, m flow.Method) (flow.ChallengeRecord, error) {
	return c.open(ctx, flow.PurposeResume, flowID, id, m)
}

// OpenSignIn opens the sign_in challenge of a sign-in by code on the sign-in identifier id
// (TDD-02 §5.2): a fresh OTP by m, sms_otp or email_code, stored as its MAC and living OTPTTL. Any
// other method is ErrMessageInvalid. The flow must be locked.
func (c *Challenges) OpenSignIn(ctx context.Context, flowID uuid.UUID, id account.Identifier, m flow.Method) (flow.ChallengeRecord, error) {
	if m != flow.MethodSMSOTP && m != flow.MethodEmailCode {
		return flow.ChallengeRecord{}, fmt.Errorf("open challenge: %w: no sign-in code by %q", ErrMessageInvalid, m)
	}
	return c.open(ctx, flow.PurposeSignIn, flowID, id, m)
}

// OpenResetLink opens the reset_link challenge of a password reset on the recovery identifier id
// (TDD-02 §6): a fresh link token, stored as its SHA-256, living LinkTTL. The flow must be locked.
func (c *Challenges) OpenResetLink(ctx context.Context, flowID uuid.UUID, id account.Identifier) (flow.ChallengeRecord, error) {
	return c.open(ctx, flow.PurposeResetLink, flowID, id, flow.MethodEmailLink)
}

// OpenResetStepUp opens the reset_step_up challenge of a password reset on the account's verified
// phone (TDD-02 §6): a fresh OTP by SMS, stored as its MAC. The flow must be locked.
func (c *Challenges) OpenResetStepUp(ctx context.Context, flowID uuid.UUID, phone account.Identifier) (flow.ChallengeRecord, error) {
	return c.open(ctx, flow.PurposeResetStepUp, flowID, phone, flow.MethodSMSOTP)
}

// OpenEmailChangeOld opens the email_change_old challenge of an email change on the account's
// current email (TDD-02 §7.1): a fresh link token, living LinkTTL. The flow must be locked.
func (c *Challenges) OpenEmailChangeOld(ctx context.Context, flowID uuid.UUID, current account.Identifier) (flow.ChallengeRecord, error) {
	return c.open(ctx, flow.PurposeEmailChangeOld, flowID, current, flow.MethodEmailLink)
}

// OpenEmailChangeNew is OpenEmailChangeOld for the email_change_new challenge on value, the
// normalised new email. It belongs to no identifier yet: the challenge holds the value itself.
func (c *Challenges) OpenEmailChangeNew(ctx context.Context, flowID uuid.UUID, value string) (flow.ChallengeRecord, error) {
	return c.openOn(ctx, flow.PurposeEmailChangeNew, flowID, nil, (identifier.Email{}).Name(), value, flow.MethodEmailLink)
}

// OpenPhoneChange opens the phone_change challenge of a phone change on value, the normalised new
// number (TDD-02 §7.3): a fresh OTP by SMS, stored as its MAC. The challenge holds the value
// itself. The flow must be locked.
func (c *Challenges) OpenPhoneChange(ctx context.Context, flowID uuid.UUID, value string) (flow.ChallengeRecord, error) {
	return c.openOn(ctx, flow.PurposePhoneChange, flowID, nil, (identifier.Phone{}).Name(), value, flow.MethodSMSOTP)
}

// OpenInvitation opens the invitation challenge on the invited email (TDD-02 §8): a fresh link
// token, stored as its SHA-256, living LinkTTL. The flow must be locked.
func (c *Challenges) OpenInvitation(ctx context.Context, flowID uuid.UUID, email account.Identifier) (flow.ChallengeRecord, error) {
	return c.open(ctx, flow.PurposeInvitation, flowID, email, flow.MethodEmailLink)
}

// open opens a challenge of purpose p on the identifier id in the flow, by method m.
func (c *Challenges) open(ctx context.Context, p flow.Purpose, flowID uuid.UUID, id account.Identifier, m flow.Method) (flow.ChallengeRecord, error) {
	idID := id.ID
	return c.openOn(ctx, p, flowID, &idID, id.Type, id.Value, m)
}

// openOn opens a challenge of purpose p to the address value of type idType, by method m, on the
// identifier identifierID; nil for a value under change, which no identifier holds yet.
func (c *Challenges) openOn(ctx context.Context, p flow.Purpose, flowID uuid.UUID, identifierID *uuid.UUID, idType, value string, m flow.Method) (flow.ChallengeRecord, error) {
	chID := c.ids.New()
	var (
		secret flow.Secret
		mac    []byte
		ttl    time.Duration
		err    error
	)
	if m == flow.MethodEmailLink {
		if secret, err = flow.NewLinkToken(c.rand); err != nil {
			return flow.ChallengeRecord{}, fmt.Errorf("open challenge: %w", err)
		}
		h := sha256.Sum256(secret)
		mac, ttl = h[:], c.rules.LinkTTL
	} else {
		if secret, err = flow.NewOTP(c.rand, c.rules.OTPLength); err != nil {
			return flow.ChallengeRecord{}, fmt.Errorf("open challenge: %w", err)
		}
		mac, ttl = c.mac.OTP(chID, secret), c.rules.OTPTTL
	}
	nc := flow.NewChallengeRecord{
		ID: chID, FlowID: flowID, Purpose: p, Method: m, IdentifierID: identifierID,
		TargetType: idType, TargetValue: value, SecretMAC: mac, Secret: secret,
		MaxAttempts: c.rules.MaxAttempts, ExpiresAt: c.clock.Now().Add(ttl),
	}
	if err := c.flows.OpenChallenge(ctx, nc); err != nil {
		return flow.ChallengeRecord{}, fmt.Errorf("open challenge: %w", err)
	}
	return flow.ChallengeRecord{
		ID: chID, FlowID: flowID, Purpose: nc.Purpose, Method: m, IdentifierID: identifierID, SecretMAC: mac,
		Challenge: flow.Challenge{MaxAttempts: nc.MaxAttempts, ExpiresAt: nc.ExpiresAt},
	}, nil
}

// Send sends the open verify_identifier, resume, sign_in, invitation, reset_link or reset_step_up challenge ch to the
// identifier id of account a, by channel, the identifier type's (TDD-02 §2.4): it is SendBatch of
// the one challenge.
func (c *Challenges) Send(ctx context.Context, a account.Account, ch flow.ChallengeRecord, id account.Identifier, channel message.Channel) error {
	_, err := c.SendBatch(ctx, id.Type, id.Value, channel, []Outgoing{{Account: a, Challenge: ch, IdentifierID: id.ID}})
	return err
}

// SMSAvailable refuses, as SendBatch does, a message by channel SMS when the hour's budget is spent;
// any other channel is nil. A step whose answer must not depend on what it finds calls it before any
// lookup (I-20). It locks and takes nothing, so SendBatch decides again.
func (c *Challenges) SMSAvailable(ctx context.Context, channel message.Channel) error {
	if channel != message.SMS {
		return nil
	}
	l, err := c.sms.Left(ctx)
	if err != nil {
		return err
	}
	if l.Left < 1 {
		return smsBudgetSpent(l.Reset)
	}
	return nil
}

// Outgoing is one message of a batch to an address: the open challenge, the account it is for and
// that account's identifier holding the address, the recipient; IdentifierID is not used for a
// challenge on a value under change, which goes to the challenge's own target. The caller guarantees, under the
// account lock, that the identifier holds the batch's address: the limits are counted on it.
type Outgoing struct {
	Account      account.Account
	Challenge    flow.ChallengeRecord
	IdentifierID uuid.UUID
}

// SendBatch sends the open challenges of out, each to its account's identifier holding the address
// value of type idType, or for a value under change to the challenge's own target, by channel (TDD-02 §2.4, §4): it checks the per-address limits once for the
// batch, then counts each send and writes its delivery request, in order, while the long window
// and, by SMS, the hour's budget have room. It returns how many, from the first, it sent. Under the address lock SendCounts takes,
// it refuses a non-empty batch whole with RESEND_TOO_SOON while a challenge to the address, of any account
// or flow, closed exhausted less than the cooldown ago (L-9), with the rest of the cooldown as the
// retry time; then with RESEND_TOO_SOON, the short window as the retry time, when the short window
// is full, and RATE_LIMITED, the long one, when the long window is (L-7, I-21, TDD-07 §5). By
// SMS, it then refuses with ErrSMSBudgetSpent when the budget is spent (L-13, TDD-07 §6). A
// refusal counts and writes nothing. An empty batch takes the address lock and runs the same
// queries, so it takes the same time, but is never refused and sends nothing. The challenges must be locked or opened in the transaction.
func (c *Challenges) SendBatch(ctx context.Context, idType, value string, channel message.Channel, out []Outgoing) (int, error) {
	counts, err := c.flows.SendCounts(ctx, idType, value, c.rules.Windows)
	if err != nil {
		return 0, fmt.Errorf("send challenge: %w", err)
	}
	if c.rules.Cooldown > 0 {
		closed, err := c.flows.ExhaustedSince(ctx, idType, value, c.rules.Cooldown)
		if err != nil {
			return 0, fmt.Errorf("send challenge: %w", err)
		}
		if closed != nil {
			if wait := closed.Add(c.rules.Cooldown).Sub(c.clock.Now()); wait > 0 && len(out) > 0 {
				return 0, &domain.Error{Code: domain.CodeResendTooSoon, Detail: "wait before asking for another code",
					RetryAfter: (wait + time.Second - 1).Truncate(time.Second)}
			}
		}
	}
	switch {
	case len(out) == 0:
		return 0, nil
	case counts.Short >= c.rules.MaxShort:
		return 0, &domain.Error{Code: domain.CodeResendTooSoon, Detail: "wait before asking for another code",
			RetryAfter: c.rules.Windows.Short}
	case counts.Long >= c.rules.MaxLong:
		return 0, &domain.Error{Code: domain.CodeRateLimited, Detail: "Too many requests; try again later.",
			RetryAfter: c.rules.Windows.Long}
	}
	n := min(len(out), c.rules.MaxLong-counts.Long)
	if channel == message.SMS { // the transaction's last lock (G-5)
		g, err := c.sms.Take(ctx, n)
		if err != nil {
			return 0, fmt.Errorf("send challenge: %w", err)
		}
		if g.Granted < 1 {
			return 0, smsBudgetSpent(g.Reset)
		}
		n = g.Granted
	}
	for _, o := range out[:n] {
		if err := c.send(ctx, o, channel); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// Addressed is one message of SendAll: the challenge to send and its address, the normalised value
// of type Type reached by Channel. It formats and logs without the value.
type Addressed struct {
	Type     string
	Value    string
	Channel  message.Channel
	Outgoing Outgoing
}

// String describes the message by its challenge and type.
func (a Addressed) String() string {
	return fmt.Sprintf("Addressed{challenge: %s, type: %s}", a.Outgoing.Challenge.ID, a.Type)
}

// GoString is String.
func (a Addressed) GoString() string { return a.String() }

// Format writes String for every verb.
func (a Addressed) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, a.String()) }

// LogValue implements slog.LogValuer with String.
func (a Addressed) LogValue() slog.Value { return slog.StringValue(a.String()) }

// SendAll sends messages to several addresses, each as SendBatch sends one. It takes the address
// locks in order of type, then value, so that two transactions sending to the same addresses do
// not deadlock (TDD-07 §5). At most one address may be by SMS, and it must sort last: an address
// lock is refused after the SMS budget's (G-5). The first refusal (refusedSend) is returned, and may
// follow messages already written: the caller rolls back, so that all are sent or none.
func (c *Challenges) SendAll(ctx context.Context, out []Addressed) error {
	sorted := slices.SortedFunc(slices.Values(out), func(a, b Addressed) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value))
	})
	for _, a := range sorted {
		if _, err := c.SendBatch(ctx, a.Type, a.Value, a.Channel, []Outgoing{a.Outgoing}); err != nil {
			return err
		}
	}
	return nil
}

// counted counts one outcome of a challenge of purpose p (auth1_challenges_total), once the
// transaction ctx is in has committed.
func (c *Challenges) counted(ctx context.Context, p flow.Purpose, result ChallengeLabel) {
	AfterCommit(ctx, func(ctx context.Context) { c.count.Challenge(ctx, p, result, 1) })
}

// consume closes the locked challenge ch as passed and counts it; false when it had closed already.
func (c *Challenges) consume(ctx context.Context, ch flow.ChallengeRecord) (bool, error) {
	return c.close(ctx, ch, true, ChallengeVerified)
}

// exhaust closes the locked challenge ch, whose last try was wrong, and counts it.
func (c *Challenges) exhaust(ctx context.Context, ch flow.ChallengeRecord) error {
	_, err := c.close(ctx, ch, false, ChallengeExhausted)
	return err
}

// expire closes the locked challenge ch, which is past its expiry, and counts it; one closed
// already stays as it is.
func (c *Challenges) expire(ctx context.Context, ch flow.ChallengeRecord) error {
	_, err := c.close(ctx, ch, false, ChallengeExpired)
	return err
}

func (c *Challenges) close(ctx context.Context, ch flow.ChallengeRecord, consumed bool, result ChallengeLabel) (bool, error) {
	ok, err := c.flows.CloseChallenge(ctx, ch.ID, consumed)
	if err == nil && ok {
		c.counted(ctx, ch.Purpose, result)
	}
	return ok, err
}

// send counts one send of o's challenge and writes its delivery request.
func (c *Challenges) send(ctx context.Context, o Outgoing, channel message.Channel) error {
	ch := o.Challenge
	sends, err := c.flows.RecordSend(ctx, ch.ID)
	if err != nil {
		return fmt.Errorf("send challenge: %w", err)
	}
	mc := Challenge{ID: ch.ID, Send: sends, ExpiresAt: ch.ExpiresAt}
	to := ToIdentifier(o.IdentifierID, channel)
	if ch.IdentifierID == nil { // a value under change, which only the challenge holds
		to = ToChallengeTarget(ch.ID, channel)
	}
	var req DeliveryRequest
	switch {
	case ch.Purpose == flow.PurposeResetLink && ch.Method == flow.MethodEmailLink:
		req, err = c.msgs.ChallengeLink(message.PasswordResetLink, mc, o.Account.Locale, to)
	case ch.Purpose == flow.PurposeResetStepUp && ch.Method == flow.MethodSMSOTP:
		req, err = c.msgs.ChallengeCode(message.PasswordResetCode, mc, o.Account.Locale, to)
	case ch.Purpose == flow.PurposeSignIn && (ch.Method == flow.MethodSMSOTP || ch.Method == flow.MethodEmailCode):
		req, err = c.msgs.ChallengeCode(message.SignInCode, mc, o.Account.Locale, to)
	case ch.Purpose == flow.PurposeEmailChangeOld && ch.Method == flow.MethodEmailLink:
		req, err = c.msgs.ChallengeLink(message.EmailChangeConfirmOld, mc, o.Account.Locale, to)
	case ch.Purpose == flow.PurposeEmailChangeNew && ch.Method == flow.MethodEmailLink:
		req, err = c.msgs.ChallengeLink(message.EmailChangeConfirmNew, mc, o.Account.Locale, to)
	case ch.Purpose == flow.PurposePhoneChange && ch.Method == flow.MethodSMSOTP:
		req, err = c.msgs.ChallengeCode(message.PhoneChangeCode, mc, o.Account.Locale, to)
	case ch.Purpose == flow.PurposeInvitation && ch.Method == flow.MethodEmailLink:
		req, err = c.msgs.InvitationLink(mc, o.Account.ID, o.Account.Locale, to)
	case ch.Purpose != flow.PurposeVerifyIdentifier && ch.Purpose != flow.PurposeResume:
		err = fmt.Errorf("%w: no message for a %s challenge by %q", ErrMessageInvalid, ch.Purpose, ch.Method)
	case ch.Purpose == flow.PurposeResume && ch.Method == flow.MethodEmailLink:
		req, err = c.msgs.ChallengeLink(message.RegistrationResume, mc, o.Account.Locale, to)
	case ch.Purpose == flow.PurposeResume:
		req, err = c.msgs.ChallengeCode(message.RegistrationResume, mc, o.Account.Locale, to)
	case ch.Method == flow.MethodEmailLink:
		req, err = c.msgs.ChallengeLink(message.EmailVerificationLink, mc, o.Account.Locale, to)
	case ch.Method == flow.MethodEmailCode:
		req, err = c.msgs.ChallengeCode(message.EmailVerificationCode, mc, o.Account.Locale, to)
	case ch.Method == flow.MethodSMSOTP:
		req, err = c.msgs.ChallengeCode(message.PhoneVerificationCode, mc, o.Account.Locale, to)
	default:
		err = fmt.Errorf("%w: no message for a %s challenge by %q", ErrMessageInvalid, ch.Purpose, ch.Method)
	}
	if err != nil {
		return fmt.Errorf("send challenge: %w", err)
	}
	if err := c.out.Delivery(ctx, o.Account.ID, req); err != nil {
		return fmt.Errorf("send challenge: %w", err)
	}
	c.counted(ctx, ch.Purpose, ChallengeSent)
	return nil
}
