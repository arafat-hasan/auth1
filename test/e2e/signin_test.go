//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// amr returns the amr of the answer's access token.
func (a answer) amr() []string {
	a.t.Helper()
	var out []string
	list, _ := claims(a.t, a.str("access_token"))["amr"].([]any)
	for _, v := range list {
		out = append(out, v.(string))
	}
	return out
}

func roles(t *testing.T, token string) []string {
	t.Helper()
	out := []string{}
	for _, v := range claims(t, token)["roles"].([]any) {
		out = append(out, v.(string))
	}
	return out
}

// TestT4OTPSignIn: a client without otp among its first factors refuses to send a sign-in code to a
// phone that it verified by a code; a client with it signs the same phone in.
func TestT4OTPSignIn(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(true) // on native, which verifies the phone
	phone := obj{"type": "phone", "value": p.phone}
	written := c.sent(p.id)
	c.post("/v1/sessions/otp", obj{"client_id": "native", "identifier": phone}).want(http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	if n := c.sent(p.id); n != written {
		t.Errorf("%d messages written for a refused request", n-written)
	}

	handle := c.post("/v1/sessions/otp", obj{"client_id": "otp", "identifier": phone}).want(http.StatusAccepted, "").str("handle")
	a := c.post("/v1/sessions/otp/verify", obj{"handle": handle, "code": c.code(p.phone, "auth.sign_in_code")}).want(http.StatusOK, "")
	if got := a.amr(); !slices.Equal(got, []string{"sms"}) || claims(t, a.str("access_token"))["sub"] != p.id {
		t.Errorf("amr %v, claims %v; want sms and account %s", got, claims(t, a.str("access_token")), p.id)
	}
}

// TestT13RolesPerClient: a token has the account's roles that its client allows, and where that is
// none the sign-in is refused.
func TestT13RolesPerClient(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	c.signIn("staff", p).want(http.StatusForbidden, "ROLE_NOT_PERMITTED") // [user] ∩ [admin]

	c.service(http.MethodPut, "/v1/accounts/"+p.id+"/roles", obj{"roles": []string{"admin", "user"}}).want(http.StatusOK, "")
	for client, want := range map[string][]string{"web": {"user"}, "native": {"admin", "user"}, "staff": {"admin"}} {
		if got := roles(t, c.signIn(client, p).want(http.StatusOK, "").str("access_token")); !slices.Equal(got, want) {
			t.Errorf("on %s: roles %v; want %v", client, got, want)
		}
	}
}

// failures fails enough sign-ins to the account to delay the next one (sign_in_failures.threshold).
func (c *client) failures(p *person) {
	c.Helper()
	for range 5 {
		c.signInFrom("native", p.email, "not-"+p.password, "").want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
	}
}

// TestT16RedisStopped: with Redis stopped, repeated failures still delay an account's sign-ins, and
// others sign in.
func TestT16RedisStopped(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p, other := c.register(false), c.register(false)
	const failed = "auth1_rate_limiter_errors_total"
	before := c.metric(failed, "")
	mustCompose(t, "stop", "redis")
	t.Cleanup(func() {
		if _, err := s.compose(context.WithoutCancel(t.Context()), "start", "--wait", "redis"); err != nil {
			t.Error(err)
		}
	})

	c.failures(p)
	c.signIn("native", p).want(http.StatusTooManyRequests, "SIGN_IN_DELAYED").retryAfter(time.Minute)
	c.signIn("native", other).want(http.StatusOK, "")
	if after := c.metric(failed, ""); after == before {
		t.Errorf("%s stayed %s: Redis was not away", failed, after)
	}
}

// TestT22FactorFailures: ten failed second factors within the hour, over several sign-ins and of
// both kinds, refuse the eleventh, right as it is.
func TestT22FactorFailures(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	app := c.enable(p)
	// mfa.attempts_per_flow is 5, so at most four wrong codes leave a sign-in open.
	wrong := []obj{totp(app.wrong()), recovery("AAAAA-AAAAA")}
	for i, n := range []int{4, 4, 1} {
		handle := c.step("native", p, "MFA_REQUIRED")
		for j := range n {
			c.secondFactor(handle, wrong[(i+j)%2]).want(http.StatusBadRequest, "CODE_INVALID")
		}
	}
	handle := c.step("native", p, "MFA_REQUIRED")
	c.secondFactor(handle, totp(app.wrong())).want(http.StatusBadRequest, "CODE_INVALID") // the tenth
	c.secondFactor(handle, recovery(app.recovery())).want(http.StatusTooManyRequests, "RATE_LIMITED").retryAfter(time.Hour)
	c.secondFactor(handle, totp(app.totp())).want(http.StatusTooManyRequests, "RATE_LIMITED")

	// An hour later the same sign-in would pass, so nothing else refused it.
	c.exec("UPDATE accounts SET factor_failures_since = now() - interval '61 minutes' WHERE id = $1", p.id)
	c.secondFactor(handle, recovery(app.recovery())).want(http.StatusOK, "")
}

// TestT30SecondStep: on a client that requires MFA no session comes before a confirmed factor, and
// enrolment gives recovery codes and a session with mfa. On one that does not, the password is
// enough for an account without TOTP, and not for one with it.
func TestT30SecondStep(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	if got := c.signIn("native", p).want(http.StatusOK, "").amr(); !slices.Equal(got, []string{"pwd"}) {
		t.Errorf("amr %v on the optional client; want pwd", got)
	}

	const sessions = "SELECT count(*) FROM sessions WHERE account_id = $1 AND client_id = 'secure'"
	step := c.signIn("secure", p).want(http.StatusAccepted, "MFA_ENROLMENT_REQUIRED")
	handle := step.str("handle")
	if _, ok := step.body["access_token"]; ok || step.header.Values("Set-Cookie") != nil {
		t.Errorf("tokens before enrolment: %s", step.raw)
	}
	app := newAuthenticator(t, c.post("/v1/sessions/mfa/enrolment", obj{"handle": handle}).want(http.StatusOK, "").str("secret"))
	c.post("/v1/sessions/mfa/enrolment/confirm", obj{"handle": handle, "code": app.wrong()}).want(http.StatusBadRequest, "CODE_INVALID")
	if n := one[int](c, sessions, p.id); n != 0 {
		t.Errorf("%d sessions before a confirmed factor; want none", n)
	}
	done := c.post("/v1/sessions/mfa/enrolment/confirm", obj{"handle": handle, "code": app.totp()}).want(http.StatusOK, "")
	app.codes = done.strs("recovery_codes")
	if n := len(app.codes); n != 10 {
		t.Errorf("%d recovery codes; want 10", n)
	}
	if got := done.amr(); !slices.Equal(got, []string{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v after enrolment; want pwd, otp, mfa", got)
	}

	for _, client := range []string{"native", "secure"} {
		if got := c.secondFactor(c.step(client, p, "MFA_REQUIRED"), recovery(app.recovery())).want(http.StatusOK, "").amr(); !slices.Contains(got, "mfa") {
			t.Errorf("amr %v on %s with a second factor; want mfa in it", got, client)
		}
	}
}

// TestT31FactorOnce: a TOTP code passes once in its step, and a recovery code once.
func TestT31FactorOnce(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	app := c.enable(p)
	for name, factor := range map[string]obj{"TOTP": totp(app.totp()), "recovery code": recovery(app.recovery())} {
		c.secondFactor(c.step("native", p, "MFA_REQUIRED"), factor).want(http.StatusOK, "")
		handle := c.step("native", p, "MFA_REQUIRED")
		if a := c.secondFactor(handle, factor); a.status != http.StatusBadRequest || a.body["code"] != "CODE_INVALID" {
			t.Errorf("the same %s again: %d %s; want CODE_INVALID", name, a.status, a.raw)
		}
		c.secondFactor(handle, recovery(app.recovery())).want(http.StatusOK, "") // the sign-in itself is fine
	}
}

// TestT34KnownDevice: failures from an unknown device delay such devices, and not the owner's.
func TestT34KnownDevice(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	device := c.signIn("web", p).want(http.StatusOK, "").cookie(deviceCookie)
	if device == "" {
		t.Fatal("no device cookie")
	}
	c.failures(p)
	c.signIn("web", p).want(http.StatusTooManyRequests, "SIGN_IN_DELAYED").retryAfter(time.Minute)
	c.signInFrom("web", p.email, p.password, strings.Repeat("A", len(device))).want(http.StatusTooManyRequests, "SIGN_IN_DELAYED")
	c.signInFrom("web", p.email, p.password, device).want(http.StatusOK, "")
}

// TestT36HashingSaturated: against one hashing slot, a burst of sign-ins is hashed one at a time, the
// rest get 503 with Retry-After, and the service goes on inside a memory limit that the hashes of
// the burst together would break.
func TestT36HashingSaturated(t *testing.T) {
	t.Parallel()
	c := newClient(t).at(s.small)
	container := strings.TrimSpace(mustCompose(t, "ps", "--quiet", s.small.service))
	state := func() string {
		out, err := s.docker(t.Context(), "inspect", "--format", "{{.State.StartedAt}} {{.State.OOMKilled}} {{.RestartCount}}", container)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	before := state()

	const burst = 40 // × 64 MiB, in 384 MiB
	answers := make([]answer, burst)
	var wg sync.WaitGroup
	defer wg.Wait() // also when this test fails first: a request may fail it only while it runs
	for i := range burst {
		wg.Go(func() { answers[i] = c.signIn("native", newPerson()) })
	}
	ended := make(chan struct{})
	go func() { wg.Wait(); close(ended) }()
	served := 0
	for running := true; running; {
		c.do(call{method: http.MethodGet, path: "/.well-known/jwks.json"}).want(http.StatusOK, "")
		select {
		case <-ended:
			running = false
		default:
			served++
		}
	}
	if served == 0 {
		t.Error("nothing was served during the burst")
	}
	hashed, refused := 0, 0
	for _, a := range answers {
		if a.t == nil {
			continue // its request failed, which was reported
		}
		if a.status == http.StatusUnauthorized {
			hashed++
			continue
		}
		refused++
		if a.status != http.StatusServiceUnavailable || a.body["code"] != "UNAVAILABLE" {
			t.Errorf("%d %s; want 503 UNAVAILABLE", a.status, a.raw)
		}
		a.retryAfter(5 * time.Second)
	}
	if hashed == 0 || refused == 0 {
		t.Errorf("%d hashed and %d refused; want some of each", hashed, refused)
	}
	if after := state(); after != before {
		t.Errorf("the container went from %q to %q; want it running on", before, after)
	}
	c.signIn("native", newPerson()).want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
}
