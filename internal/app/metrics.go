package app

import (
	"context"

	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// Metrics counts the outcomes of the flows (TDD-08 §5.2, which says what each one is). A use case
// counts an outcome after the transaction that decided it, with AfterCommit when it is still inside
// one. A client that is not configured is not counted. No method takes anything personal (G-6), and
// none can fail or block. Implementations are safe for concurrent use.
type Metrics interface {
	// SignIn counts one answered step of a sign-in: auth1_sign_ins_total.
	SignIn(ctx context.Context, clientID string, step flow.Step, result SignInLabel)
	// Refresh counts one refresh: auth1_refresh_total.
	Refresh(ctx context.Context, clientID string, result RefreshLabel)
	// Registration counts one registration or invitation reaching stage: auth1_registrations_total.
	Registration(ctx context.Context, clientID string, stage RegistrationStage)
	// Challenge counts n challenges of purpose p coming to result: auth1_challenges_total.
	Challenge(ctx context.Context, p flow.Purpose, result ChallengeLabel, n int)
	// SecondFactor counts one TOTP or recovery code checked: auth1_second_factor_total.
	SecondFactor(ctx context.Context, kind flow.SecondFactor, ok bool)
}

// SignInLabel is the result label of auth1_sign_ins_total.
type SignInLabel string

// The results of a sign-in's step.
const (
	SignInOK                SignInLabel = "ok"
	SignInRestricted        SignInLabel = "restricted"
	SignInInvalid           SignInLabel = "invalid"
	SignInDelayed           SignInLabel = "delayed"
	SignInPending           SignInLabel = "pending"
	SignInRole              SignInLabel = "role"
	SignInMFARequired       SignInLabel = "mfa_required"
	SignInEnrolmentRequired SignInLabel = "enrolment_required"
)

// SignInLabels returns the results that step can have.
func SignInLabels(step flow.Step) []SignInLabel {
	out := []SignInLabel{SignInOK, SignInRestricted, SignInInvalid, SignInDelayed, SignInRole}
	if step == flow.StepFirstFactor {
		out = append(out, SignInPending, SignInMFARequired, SignInEnrolmentRequired)
	}
	return out
}

// RefreshLabel is the result label of auth1_refresh_total.
type RefreshLabel string

// The results of a refresh.
const (
	RefreshOK      RefreshLabel = "ok"
	RefreshGrace   RefreshLabel = "grace"
	RefreshReuse   RefreshLabel = "reuse"
	RefreshInvalid RefreshLabel = "invalid"
)

// RefreshLabels returns every RefreshLabel.
func RefreshLabels() []RefreshLabel {
	return []RefreshLabel{RefreshOK, RefreshGrace, RefreshReuse, RefreshInvalid}
}

// RegistrationStage is the stage label of auth1_registrations_total.
type RegistrationStage string

// The stages of a registration.
const (
	RegistrationBegun  RegistrationStage = "started"
	RegistrationDone   RegistrationStage = "completed"
	RegistrationLapsed RegistrationStage = "expired"
)

// RegistrationStages returns every RegistrationStage.
func RegistrationStages() []RegistrationStage {
	return []RegistrationStage{RegistrationBegun, RegistrationDone, RegistrationLapsed}
}

// ChallengeLabel is the result label of auth1_challenges_total.
type ChallengeLabel string

// The results of a challenge.
const (
	ChallengeSent      ChallengeLabel = "sent"
	ChallengeVerified  ChallengeLabel = "verified"
	ChallengeWrong     ChallengeLabel = "wrong"
	ChallengeExhausted ChallengeLabel = "exhausted"
	ChallengeExpired   ChallengeLabel = "expired"
)

// ChallengeLabels returns every ChallengeLabel.
func ChallengeLabels() []ChallengeLabel {
	return []ChallengeLabel{ChallengeSent, ChallengeVerified, ChallengeWrong, ChallengeExhausted, ChallengeExpired}
}

// countRegistration counts a registration or invitation of client clientID reaching stage, once
// the transaction ctx is in has committed.
func countRegistration(ctx context.Context, m Metrics, clientID string, stage RegistrationStage) {
	AfterCommit(ctx, func(ctx context.Context) { m.Registration(ctx, clientID, stage) })
}
