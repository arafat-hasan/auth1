package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"unicode/utf8"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
)

// SignIn is the sign-in the handlers call (TDD-02 §5): app.SignIn.
type SignIn interface {
	Password(ctx context.Context, cmd app.SignInPassword) (app.SignInResult, error)
	SecondFactor(ctx context.Context, cmd app.SignInSecondFactor) (app.SignedIn, error)
	RequestOTP(ctx context.Context, cmd app.RequestSignInOTP) (app.OTPStarted, error)
	VerifyOTP(ctx context.Context, cmd app.VerifySignInOTP) (app.SignInResult, error)
}

// replacedCookie is the refresh cookie of a request that may complete a sign-in, nil without one.
func replacedCookie(ctx context.Context) session.Secret {
	if v, ok := browser.RefreshCookie(ctx); ok {
		return session.Secret(v)
	}
	return nil
}

// SignIn serves POST /v1/sessions.
func (a *API) SignIn(ctx context.Context, req gen.SignInRequestObject) (gen.SignInResponseObject, error) {
	if a.signIn == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	cmd := app.SignInPassword{ClientID: b.ClientId, Type: string(b.Identifier.Type), Value: b.Identifier.Value,
		Password: flow.Secret(b.Password), RefreshCookie: replacedCookie(ctx), Origin: browser.Origin(ctx), IP: clientip.From(ctx)}
	if p := req.Params.UnderscoreUnderscoreHostAuth1Dev; p != nil {
		cmd.DeviceCookie = *p
	}
	if p := req.Params.UserAgent; p != nil {
		cmd.UserAgent = *p
	}
	res, err := a.signIn.Password(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if s := res.Step; s != nil {
		return stepAnswer(s), nil
	}
	return a.tokens(res.Tokens), nil
}

// RequestSignInOtp serves POST /v1/sessions/otp: the same answer whether or not the identifier is
// known (I-20).
func (a *API) RequestSignInOtp(ctx context.Context, req gen.RequestSignInOtpRequestObject) (gen.RequestSignInOtpResponseObject, error) {
	if a.signIn == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	started, err := a.signIn.RequestOTP(ctx, app.RequestSignInOTP{ClientID: b.ClientId, Type: string(b.Identifier.Type),
		Value: b.Identifier.Value, Origin: browser.Origin(ctx), IP: clientip.From(ctx)})
	if err != nil {
		return nil, err
	}
	return otpStarted{gen.OtpSignInStarted{Handle: string(started.Handle), ExpiresAt: started.ExpiresAt}}, nil
}

// VerifySignInOtp serves POST /v1/sessions/otp/verify; its answers are SignIn's.
func (a *API) VerifySignInOtp(ctx context.Context, req gen.VerifySignInOtpRequestObject) (gen.VerifySignInOtpResponseObject, error) {
	if a.signIn == nil {
		return nil, gen.ErrNotImplemented
	}
	cmd := app.VerifySignInOTP{Handle: flow.Secret(req.Body.Handle), Code: flow.Secret(req.Body.Code),
		RefreshCookie: replacedCookie(ctx), Origin: browser.Origin(ctx), IP: clientip.From(ctx)}
	if p := req.Params.UnderscoreUnderscoreHostAuth1Dev; p != nil {
		cmd.DeviceCookie = *p
	}
	if p := req.Params.UserAgent; p != nil {
		cmd.UserAgent = *p
	}
	res, err := a.signIn.VerifyOTP(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if s := res.Step; s != nil {
		return stepAnswer(s), nil
	}
	return a.tokens(res.Tokens), nil
}

// CompleteSignIn serves POST /v1/sessions/mfa: the second step of a sign-in, with a TOTP code or
// a recovery code (TDD-03 §3.4).
func (a *API) CompleteSignIn(ctx context.Context, req gen.CompleteSignInRequestObject) (gen.CompleteSignInResponseObject, error) {
	if a.signIn == nil {
		return nil, gen.ErrNotImplemented
	}
	v, err := secondFactorValue(req.Body.SecondFactor)
	if err != nil {
		return nil, err
	}
	cmd := app.SignInSecondFactor{Handle: flow.Secret(req.Body.Handle), Value: v, RefreshCookie: replacedCookie(ctx),
		Origin: browser.Origin(ctx), IP: clientip.From(ctx)}
	if p := req.Params.UserAgent; p != nil {
		cmd.UserAgent = *p
	}
	signed, err := a.signIn.SecondFactor(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return a.tokens(&signed), nil
}

// totpPattern is the contract's TotpCode.
var totpPattern = regexp.MustCompile(`^[0-9]{6}$`)

// The contract's lengths of a RecoveryCode, in characters.
const (
	recoveryCodeMin = 10
	recoveryCodeMax = 16
)

// secondFactorValue reads the contract's SecondFactor, a oneOf the generated binding does not
// check: exactly one of totp, six digits, and recovery_code, 10 to 16 characters, and nothing
// else; otherwise 422 VALIDATION_FAILED, before the use case counts anything.
func secondFactorValue(u gen.SecondFactor) (app.SecondFactorValue, error) {
	invalid := &domain.Error{Code: domain.CodeValidationFailed, Detail: "The second factor is not valid.",
		Fields: []domain.FieldError{{Field: "second_factor", Code: domain.FieldNotAllowed}}}
	raw, err := u.MarshalJSON()
	if err != nil {
		return app.SecondFactorValue{}, invalid
	}
	var b struct {
		TOTP         *string `json:"totp"`
		RecoveryCode *string `json:"recovery_code"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return app.SecondFactorValue{}, invalid
	}
	switch {
	case b.TOTP != nil && b.RecoveryCode == nil && totpPattern.MatchString(*b.TOTP):
		return app.SecondFactorValue{TOTP: flow.Secret(*b.TOTP)}, nil
	case b.RecoveryCode != nil && b.TOTP == nil:
		if n := utf8.RuneCountInString(*b.RecoveryCode); n >= recoveryCodeMin && n <= recoveryCodeMax {
			return app.SecondFactorValue{RecoveryCode: flow.Secret(*b.RecoveryCode)}, nil
		}
	}
	return app.SecondFactorValue{}, invalid
}

// tokens is the token response of a completed sign-in (TDD-04 §1) with its cookies: the refresh
// cookie for a browser client, the refresh token in the body for a native one, and a new device
// cookie when one was issued.
func (a *API) tokens(s *app.SignedIn) signInTokens {
	t := signInTokens{body: gen.TokenResponse{
		AccessToken: s.Access.Token, TokenType: gen.TokenResponseTokenTypeBearer, ExpiresIn: int(s.ExpiresIn.Seconds()),
		SessionId: s.SessionID, AccountStatus: gen.SessionStatus(s.Status), StatusUntil: s.StatusUntil,
	}}
	if s.BodyTransport {
		refresh := string(s.Refresh)
		t.body.RefreshToken = &refresh
	} else {
		t.cookies = append(t.cookies, a.refreshCookie(string(s.Refresh), int(s.RefreshMaxAge.Seconds())))
	}
	if s.DeviceCookie != "" {
		t.cookies = append(t.cookies, (&http.Cookie{
			Name: app.DeviceCookieName, Value: s.DeviceCookie, Path: "/", MaxAge: int(app.DeviceCookieMaxAge.Seconds()),
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
		}).String())
	}
	return t
}

// signInTokens is the 200 answer of a sign-in. The generated response sets one Set-Cookie
// header; a sign-in may set two.
type signInTokens struct {
	body    gen.TokenResponse
	cookies []string
}

// VisitSignInResponse writes the answer.
func (t signInTokens) VisitSignInResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, t.body, t.cookies)
}

// VisitVerifySignInOtpResponse writes the answer.
func (t signInTokens) VisitVerifySignInOtpResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, t.body, t.cookies)
}

// VisitCompleteSignInResponse writes the answer.
func (t signInTokens) VisitCompleteSignInResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, t.body, t.cookies)
}

// VisitCompleteRegistrationResponse writes the answer.
func (t signInTokens) VisitCompleteRegistrationResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, t.body, t.cookies)
}

// signInStep is the 202 answer of a sign-in that continues with a second step. Its handle is a
// secret, so it too is sent with Cache-Control: no-store.
type signInStep struct{ body gen.MfaStep }

func stepAnswer(s *app.SignInStep) signInStep {
	return signInStep{gen.MfaStep{Code: gen.MfaStepCode(s.Code), FlowId: s.FlowID, Handle: string(s.Handle),
		ExpiresAt: s.ExpiresAt}}
}

// VisitVerifySignInOtpResponse writes the answer.
func (s signInStep) VisitVerifySignInOtpResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusAccepted, s.body, nil)
}

// otpStarted is the 202 answer of a request for a sign-in code. Its handle is a secret.
type otpStarted struct{ body gen.OtpSignInStarted }

// VisitRequestSignInOtpResponse writes the answer.
func (o otpStarted) VisitRequestSignInOtpResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusAccepted, o.body, nil)
}

// VisitSignInResponse writes the answer.
func (s signInStep) VisitSignInResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusAccepted, s.body, nil)
}

// VisitCompleteRegistrationResponse writes the answer.
func (s signInStep) VisitCompleteRegistrationResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusAccepted, s.body, nil)
}

// writeJSON writes body as JSON with status, Cache-Control: no-store and the cookies.
func writeJSON(w http.ResponseWriter, status int, body any, cookies []string) error {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(body); err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	for _, c := range cookies {
		h.Add("Set-Cookie", c)
	}
	w.WriteHeader(status)
	_, err := buf.WriteTo(w)
	return err
}
