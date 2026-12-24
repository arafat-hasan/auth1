package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// otpTry is one try at an OTP challenge (TDD-02 §2.2). At most one of
// closed and wrong is set; neither is the right code, which consumed the challenge.
type otpTry struct {
	closed bool // nothing was counted: the challenge took no more tries
	wrong  bool
	left   int // the tries a wrong one leaves; at 0 the challenge is closed
}

// tryOTP verifies code against the locked challenge ch (TDD-02 §2.2): it counts the try, whatever
// its outcome, consumes the challenge on the right code and closes it on the last wrong one. The
// caller commits a wrong try (I-4), then counts one that TDD-02 §2.2 step 4 puts in L-11 with
// SecondFactor.wrongOTP; a sign-in code's is not.
func tryOTP(ctx context.Context, flows Flows, mac MAC, ch flow.ChallengeRecord, code flow.Secret, now time.Time) (otpTry, error) {
	matched := subtle.ConstantTimeCompare(mac.OTP(ch.ID, code), ch.SecretMAC) == 1
	v := flow.Verify(ch.Challenge, matched, now)
	if v.Outcome == flow.Closed {
		return otpTry{closed: true}, nil
	}
	attempts, ok, err := flows.Attempt(ctx, ch.ID)
	if err != nil {
		return otpTry{}, err
	}
	if !ok {
		return otpTry{closed: true}, nil
	}
	switch v.Outcome {
	case flow.Wrong:
		return otpTry{wrong: true, left: ch.MaxAttempts - attempts}, nil
	case flow.Exhausted:
		_, err := flows.CloseChallenge(ctx, ch.ID, false)
		return otpTry{wrong: true}, err
	}
	ok, err = flows.CloseChallenge(ctx, ch.ID, true)
	return otpTry{closed: !ok}, err
}

// wrongOTP counts a committed wrong OTP try on the flow f (L-10) and its account (L-11), and
// returns the answer: CHALLENGE_CLOSED when the flow closed; else RATE_LIMITED when the try took the
// account past L-11 (the one that reaches it is still answered as wrong); else CHALLENGE_CLOSED when
// it left the challenge no tries; else CODE_INVALID with the fewer tries left of the challenge and
// the flow.
// Call it after the transaction that counted the try, outside any.
func (s *SecondFactor) wrongOTP(ctx context.Context, f flow.Flow, left int) (answer, err error) {
	failure, err := s.Fail(ctx, f.AccountID, &f)
	if err != nil {
		return nil, err
	}
	answer = s.Answer(failure, true)
	if left == 0 && !hasCode(answer, domain.CodeRateLimited) {
		return challengeClosed(), nil
	}
	var de *domain.Error
	if errors.As(answer, &de) && de.AttemptsLeft != nil && left < *de.AttemptsLeft {
		de.AttemptsLeft = &left
	}
	return answer, nil
}
