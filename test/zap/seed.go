package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

const (
	password = "correct-horse-battery-staple"
	support  = "spiffe://cluster.local/ns/example/sa/support" // every scope (config.yaml)
	// messageWait is how long a message may take to arrive.
	messageWait = 30 * time.Second
)

// obj is a JSON object, or the fields of a form.
type obj = map[string]any

// example is a request that an operation answers with success, once at least.
type example struct {
	params map[string]string // by the parameter's name; the header ones too
	body   obj
	token  string // the access token
}

// seeder makes the examples through the API, as people and services would. Its methods panic with a
// seedError, which examples returns.
type seeder struct {
	ctx        context.Context
	api, inbox string
	config     string // prepare's directory
	http       *http.Client
	used       map[string]bool // the messages taken, by request id
	phones     int
}

type seedError struct{ error }

func newSeeder(ctx context.Context, api, inbox, config string) *seeder {
	return &seeder{ctx: ctx, api: api, inbox: inbox, config: config,
		http: &http.Client{Timeout: 30 * time.Second}, used: map[string]bool{}}
}

func fail(format string, args ...any) { panic(seedError{fmt.Errorf(format, args...)}) }

// person is somebody with an account.
type person struct{ email, phone, id, token, refresh, session string }

func (s *seeder) person() *person {
	s.phones++
	return &person{email: "p" + random(6) + "@example.org", phone: fmt.Sprintf("+447400%06d", s.phones)}
}

// call is a request; the zero values are left out.
type call struct {
	method, path, token string
	body                obj
	service             bool // as the support service
}

// do sends q and returns the answer's body, unless its status is not want.
func (s *seeder) do(want int, q call) obj {
	body, err := json.Marshal(q.body)
	if err != nil {
		fail("%s: %w", q.path, err)
	}
	if q.body == nil {
		body = nil
	}
	req, err := http.NewRequestWithContext(s.ctx, q.method, s.api+q.path, bytes.NewReader(body)) //nolint:gosec // the address is the scanned stack, from scripts/zap.sh
	if err != nil {
		fail("%w", err)
	}
	if q.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if q.token != "" {
		req.Header.Set("Authorization", "Bearer "+q.token)
	}
	if q.service {
		req.Header.Set("X-Forwarded-Client-Cert", "URI="+support)
		req.Header.Set("Idempotency-Key", random(8))
	}
	status, raw := s.send(req)
	if status != want {
		fail("%s %s: %d %s; want %d", q.method, q.path, status, raw, want)
	}
	var out obj
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			fail("%s %s: %w", q.method, q.path, err)
		}
	}
	return out
}

func (s *seeder) send(req *http.Request) (int, []byte) {
	resp, err := s.http.Do(req) //nolint:gosec // as above
	if err != nil {
		fail("%w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		fail("%w", err)
	}
	return resp.StatusCode, raw
}

func (s *seeder) post(want int, path string, body obj) obj {
	return s.do(want, call{method: http.MethodPost, path: path, body: body})
}

// inboxOf fills out from the fake notification service.
func (s *seeder) inboxOf(path string, out any) {
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.inbox+path, nil) //nolint:gosec // as above
	if err != nil {
		fail("%w", err)
	}
	status, raw := s.send(req)
	if err := json.Unmarshal(raw, out); err != nil || status != http.StatusOK {
		fail("notification service %s: %d %v", path, status, err)
	}
}

// message waits for a message of the type to the address, not taken yet, and takes the oldest.
func (s *seeder) message(to, typ, variable string) string {
	for deadline := time.Now().Add(messageWait); ; {
		var got struct {
			Messages []struct {
				RequestID string `json:"request_id"`
				Type      string `json:"type"`
				Variables obj    `json:"variables"`
			} `json:"messages"`
		}
		s.inboxOf("/messages?to="+url.QueryEscape(to), &got)
		for _, m := range slices.Backward(got.Messages) {
			if m.Type == typ && !s.used[m.RequestID] {
				s.used[m.RequestID] = true
				return str(m.Variables, variable)
			}
		}
		if time.Now().After(deadline) {
			fail("no %s to %s after %s", typ, to, messageWait)
		}
		s.sleep(50 * time.Millisecond)
	}
}

func (s *seeder) sleep(d time.Duration) {
	select {
	case <-time.After(d):
	case <-s.ctx.Done():
		fail("%w", s.ctx.Err())
	}
}

// link is message for a link: it returns the link's token.
func (s *seeder) link(to, typ string) string {
	_, token, ok := strings.Cut(s.message(to, typ, "link"), "#token=")
	if !ok {
		fail("the %s to %s has no token", typ, to)
	}
	return token
}

func str(body obj, name string) string {
	v, _ := body[name].(string)
	if v == "" {
		fail("no %s in an answer", name)
	}
	return v
}

// start starts a registration on the client, with the email alone or with the phone too.
func (s *seeder) start(client string, p *person, phone bool) (flow, handle string) {
	ids := obj{"email": p.email}
	if phone {
		ids["phone"] = p.phone
	}
	a := s.post(http.StatusCreated, "/v1/registrations", registration(client, ids))
	return str(a, "flow_id"), str(a, "handle")
}

func registration(client string, ids obj) obj {
	return obj{"client_id": client, "display_name": "Person", "locale": "en", "password": password, "identifiers": ids}
}

func (s *seeder) emailCode(p *person) string {
	return s.message(p.email, "auth.email_verification_code", "code")
}

func (s *seeder) verified(client string, p *person, phone bool) (flow, handle string) {
	flow, handle = s.start(client, p, phone)
	verify := func(typ, code string) {
		s.post(http.StatusOK, "/v1/registrations/"+flow+"/verify", obj{"handle": handle, "identifier_type": typ, "code": code})
	}
	verify("email", s.emailCode(p))
	if phone {
		verify("phone", s.message(p.phone, "auth.phone_verification_code", "code"))
	}
	return flow, handle
}

// register gives a new person an active account, signed in on the client.
func (s *seeder) register(client string, phone bool) *person {
	p := s.person()
	flow, handle := s.verified(client, p, phone)
	p.signedIn(s.post(http.StatusOK, "/v1/registrations/"+flow+"/complete", obj{"handle": handle}))
	me := s.do(http.StatusOK, call{method: http.MethodGet, path: "/v1/me", token: p.token})
	p.id = str(me, "account_id")
	return p
}

func (p *person) signedIn(a obj) {
	p.token, p.session = str(a, "access_token"), str(a, "session_id")
	p.refresh, _ = a["refresh_token"].(string)
}

func signIn(client string, p *person) obj {
	return obj{"client_id": client, "identifier": identifier("email", p.email), "password": password}
}

func identifier(typ, value string) obj { return obj{"type": typ, "value": value} }

// totp is a code that auth1 takes for up to 90 s: the one of the next step.
func totp(secret string) string {
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		fail("%w", err)
	}
	return fmt.Sprintf("%06d", mfa.Code(raw, mfa.Step(time.Now())+1, 6))
}

func (s *seeder) me(want int, p *person, path string, body obj) obj {
	return s.do(want, call{method: http.MethodPost, path: path, token: p.token, body: body})
}

func proof(more obj) obj {
	body := obj{"current_password": password}
	for k, v := range more {
		body[k] = v
	}
	return body
}

// enrolled is register with TOTP on; it returns the recovery codes too.
func (s *seeder) enrolled() (*person, []any) {
	p := s.register("native", false)
	secret := str(s.me(http.StatusOK, p, "/v1/me/totp", proof(nil)), "secret")
	codes, _ := s.me(http.StatusOK, p, "/v1/me/totp/confirm", obj{"code": totp(secret)})["recovery_codes"].([]any)
	if len(codes) < 2 {
		fail("no recovery codes")
	}
	return p, codes
}

// enrolment is a sign-in that must enrol TOTP first.
func (s *seeder) enrolment() (handle string) {
	p := s.register("native", false)
	return str(s.post(http.StatusAccepted, "/v1/sessions", signIn("secure", p)), "handle")
}

// phoneChange starts one, and returns the flow and its handle.
func (s *seeder) phoneChange() (p *person, flow, handle, phone string) {
	p, phone = s.register("native", false), s.person().phone
	a := s.me(http.StatusAccepted, p, "/v1/me/phone-changes", proof(obj{"new_phone": phone}))
	return p, str(a, "flow_id"), str(a, "handle"), phone
}

// reset asks for a password reset and returns the token of its link.
func (s *seeder) reset() string {
	p := s.register("web", false)
	s.post(http.StatusAccepted, "/v1/password-resets", obj{"client_id": "web", "value": p.email})
	return s.link(p.email, "auth.password_reset_link")
}

func invitation() obj {
	return obj{"email": "i" + random(6) + "@example.org", "display_name": "Invited", "client_id": "native", "roles": []any{"user"}, "locale": "en"}
}

// delivery is a delivery request as auth1 sent it, asked of the resolver.
func (s *seeder) delivery() obj {
	s.start("native", s.person(), false)
	for range 100 {
		var got struct {
			Requests []obj `json:"requests"`
		}
		s.inboxOf("/requests", &got)
		if n := len(got.Requests); n > 0 {
			r := got.Requests[n-1]
			return obj{"request_id": r["request_id"], "type": r["type"], "references": []any{r["recipient"]}}
		}
		s.sleep(100 * time.Millisecond)
	}
	fail("no delivery request arrived")
	return nil
}

// makers has the example of each operation of the contract. What one path changes, no other needs:
// each has an account of its own, but the operations of one path, which share its token.
func (s *seeder) makers() map[string]func() example {
	account := func(body obj) func() example {
		return func() example {
			return example{params: map[string]string{"accountId": s.register("native", false).id, "Auth1-Actor": "staff:7f3c"}, body: body}
		}
	}
	own, sessions, mfaOff := (*person)(nil), (*person)(nil), (*person)(nil)
	shared := func(p **person, body obj) func() example {
		return func() example {
			if *p == nil {
				*p = s.register("native", false)
			}
			return example{token: (*p).token, body: body}
		}
	}
	bearer := func(client string, body obj) func() example {
		return func() example { return example{token: s.register(client, false).token, body: body} }
	}
	return map[string]func() example{
		"getJwks":           func() example { return example{params: map[string]string{"If-None-Match": `"none"`}} },
		"getServerMetadata": func() example { return example{} },

		"startRegistration": func() example {
			p := s.person()
			return example{body: registration("native", obj{"email": p.email, "phone": p.phone})}
		},
		"requestRegistrationResume": func() example {
			p := s.person()
			s.start("native", p, false)
			return example{body: obj{"client_id": "native", "identifier": identifier("email", p.email)}}
		},
		"verifyRegistrationResume": func() example {
			p := s.person()
			s.start("native", p, false)
			s.post(http.StatusAccepted, "/v1/registrations/resume", obj{"client_id": "native", "identifier": identifier("email", p.email)})
			return example{body: obj{"identifier": identifier("email", p.email), "code": s.message(p.email, "auth.registration_resume", "code")}}
		},
		"verifyRegistrationCode": func() example {
			p := s.person()
			flow, handle := s.start("native", p, false)
			return example{params: map[string]string{"flowId": flow}, body: obj{"handle": handle, "identifier_type": "email", "code": s.emailCode(p)}}
		},
		"resendRegistrationVerification": func() example {
			flow, handle := s.start("native", s.person(), false)
			return example{params: map[string]string{"flowId": flow}, body: obj{"handle": handle, "identifier_type": "email"}}
		},
		"completeRegistration": func() example {
			flow, handle := s.verified("native", s.person(), false)
			return example{params: map[string]string{"flowId": flow}, body: obj{"handle": handle}}
		},
		"confirmVerificationLink": func() example {
			p, to := s.register("web", false), s.person().email
			s.me(http.StatusAccepted, p, "/v1/me/email-changes", proof(obj{"new_email": to}))
			return example{body: obj{"token": s.link(to, "auth.email_change_confirm_new")}}
		},

		"signIn": func() example { return example{body: signIn("native", s.register("native", false))} },
		"requestSignInOtp": func() example {
			return example{body: obj{"client_id": "native", "identifier": identifier("phone", s.register("native", true).phone)}}
		},
		"verifySignInOtp": func() example {
			p := s.register("native", true)
			a := s.post(http.StatusAccepted, "/v1/sessions/otp", obj{"client_id": "native", "identifier": identifier("phone", p.phone)})
			return example{body: obj{"handle": str(a, "handle"), "code": s.message(p.phone, "auth.sign_in_code", "code")}}
		},
		"completeSignIn": func() example {
			p, codes := s.enrolled()
			a := s.post(http.StatusAccepted, "/v1/sessions", signIn("native", p))
			return example{body: obj{"handle": str(a, "handle"), "second_factor": obj{"recovery_code": codes[0]}}}
		},
		"startEnrolment": func() example { return example{body: obj{"handle": s.enrolment()}} },
		"confirmEnrolment": func() example {
			handle := s.enrolment()
			secret := str(s.post(http.StatusOK, "/v1/sessions/mfa/enrolment", obj{"handle": handle}), "secret")
			return example{body: obj{"handle": handle, "code": totp(secret)}}
		},
		"refreshSession": func() example {
			return example{body: obj{"refresh_token": s.register("native", false).refresh}}
		},
		"signOut": bearer("native", nil),

		"getMe":                shared(&own, nil),
		"updateMe":             shared(&own, obj{"display_name": "Someone Else", "locale": "en"}),
		"listMySessions":       shared(&sessions, nil),
		"signOutOtherSessions": shared(&sessions, nil),
		"revokeMySession": func() example {
			p := s.register("native", false)
			other := s.post(http.StatusOK, "/v1/sessions", signIn("native", p))
			return example{token: p.token, params: map[string]string{"sessionId": str(other, "session_id")}}
		},
		// To the same password, so that the active scan's requests still prove the current one.
		"changePassword":   bearer("native", proof(obj{"new_password": password})),
		"startEmailChange": bearer("web", proof(obj{"new_email": "n" + random(6) + "@example.org"})),
		"startPhoneChange": bearer("native", proof(obj{"new_phone": s.person().phone})),
		"verifyPhoneChange": func() example {
			p, flow, handle, phone := s.phoneChange()
			return example{token: p.token, params: map[string]string{"flowId": flow},
				body: obj{"handle": handle, "code": s.message(phone, "auth.phone_change_code", "code")}}
		},
		"resendPhoneChange": func() example {
			p, flow, handle, _ := s.phoneChange()
			return example{token: p.token, params: map[string]string{"flowId": flow}, body: obj{"handle": handle}}
		},
		"startTotpEnrolment": shared(&mfaOff, proof(nil)),
		"removeTotp":         shared(&mfaOff, proof(nil)),
		"confirmTotpEnrolment": func() example {
			p := s.register("native", false)
			secret := str(s.me(http.StatusOK, p, "/v1/me/totp", proof(nil)), "secret")
			return example{token: p.token, body: obj{"code": totp(secret)}}
		},
		"startTotpReplacement": func() example {
			p, codes := s.enrolled()
			return example{token: p.token, body: proof(obj{"second_factor": obj{"recovery_code": codes[0]}})}
		},
		"confirmTotpReplacement": func() example {
			p, codes := s.enrolled()
			a := s.me(http.StatusOK, p, "/v1/me/totp/replacement", proof(obj{"second_factor": obj{"recovery_code": codes[0]}}))
			return example{token: p.token, params: map[string]string{"flowId": str(a, "flow_id")},
				body: obj{"handle": str(a, "handle"), "code": totp(str(a, "secret"))}}
		},
		"regenerateRecoveryCodes": func() example {
			p, codes := s.enrolled()
			return example{token: p.token, body: proof(obj{"second_factor": obj{"recovery_code": codes[0]}})}
		},

		"requestPasswordReset": func() example {
			return example{body: obj{"client_id": "web", "value": s.register("web", false).email}}
		},
		"startPasswordReset": func() example { return example{body: obj{"token": s.reset()}} },
		"completePasswordReset": func() example {
			token := s.reset()
			a := s.post(http.StatusOK, "/v1/password-resets/start", obj{"token": token})
			return example{params: map[string]string{"flowId": str(a, "flow_id")}, body: obj{"token": token, "new_password": password}}
		},

		"createInvitation": func() example {
			return example{params: map[string]string{"Auth1-Actor": "staff:7f3c"}, body: invitation()}
		},
		"acceptInvitation": func() example {
			in := invitation()
			s.do(http.StatusCreated, call{method: http.MethodPost, path: "/v1/invitations", body: in, service: true})
			return example{body: obj{"token": s.link(str(in, "email"), "auth.invitation_link"), "password": password, "locale": "en"}}
		},

		"introspectToken": func() example {
			return example{body: obj{"token": s.register("native", false).token, "token_type_hint": "access_token"}}
		},
		"batchGetAccounts": func() example { return example{body: obj{"ids": []any{s.register("native", false).id}}} },
		"searchAccounts": func() example {
			return example{body: obj{"identifier": identifier("email", s.register("native", false).email)}}
		},
		"listAccounts": func() example {
			return example{body: obj{"statuses": []any{"active"}, "roles": []any{"user"}, "limit": 2}}
		},

		"setAccountStatus":             account(obj{"status": "suspended", "reason_code": "admin_action", "revoke_sessions": true}),
		"setAccountRoles":              account(obj{"roles": []any{"user", "admin"}}),
		"revokeAccountSessions":        account(nil),
		"resetAccountMfa":              account(nil),
		"startSupportIdentifierChange": account(obj{"client_id": "web", "identifier": identifier("email", "s"+random(6)+"@example.org")}),
		"deleteAccount":                account(nil),

		"resolveDeliveryReferences": func() example { return example{body: s.delivery()} },
		"issueServiceToken": func() example {
			signed, err := assertion(s.config)
			if err != nil {
				fail("%w", err)
			}
			return example{body: obj{"grant_type": "client_credentials", "scope": "tokens:introspect",
				"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": signed}}
		},
	}
}

// examples makes the example of every operation, those that stop working soonest last.
func (s *seeder) examples() (out map[string]example, err error) {
	defer func() {
		if r := recover(); r != nil {
			failed, ok := r.(seedError)
			if !ok {
				panic(r)
			}
			err = failed.error
		}
	}()
	out = map[string]example{}
	makers := s.makers()
	last := []string{"issueServiceToken", "confirmEnrolment", "confirmTotpEnrolment", "confirmTotpReplacement"}
	for id, make := range makers {
		if !slices.Contains(last, id) {
			out[id] = make()
		}
	}
	for _, id := range last {
		out[id] = makers[id]()
	}
	return out, nil
}
