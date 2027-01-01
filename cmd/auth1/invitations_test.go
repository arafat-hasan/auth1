package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// The invitation callers: inviter holds accounts:invite, ctlNone does not.
const inviter = "spiffe://cluster.local/ns/test/sa/onboarding"

const invitationType = "auth.invitation_link"

// withInviter adds the secure client and the invitation callers to the example, and requires a phone.
func withInviter(t *testing.T, cfg string) string {
	t.Helper()
	const line = "  callers:                                # scopes by service identity; no default\n"
	out := strings.Replace(withSecureClient(t, cfg), line, line+
		"    - identity: "+inviter+"\n      scopes: [accounts:invite]\n"+
		"    - identity: "+ctlNone+"\n      scopes: [directory:read]\n", 1)
	out = strings.Replace(out, "phone: { required: false,", "phone: { required: true,", 1)
	if !strings.Contains(out, inviter) || !strings.Contains(out, "phone: { required: true,") {
		t.Fatal("the example's callers or phone policy changed; update the test")
	}
	return out
}

// inviteServer is serve with the inviter, whose exchanges one contract validator checks.
type inviteServer struct {
	signInServer
	v *apitest.Validator
}

// inviteBody is the request that invites email to client with the role user.
func inviteBody(client, email string) string {
	return fmt.Sprintf(`{"email":%q,"display_name":"Grace Hopper","client_id":%q,"roles":["user"]}`, email, client)
}

// invite posts an invitation as identity, under key.
func (s inviteServer) invite(t *testing.T, identity, key, body string) answer {
	t.Helper()
	build := func(base string) *http.Request {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/v1/invitations", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		req.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+identity)
		return req
	}
	resp, err := http.DefaultClient.Do(build(s.api))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	s.v.Check(t, build(""), resp)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: resp.StatusCode, header: resp.Header, raw: raw}
	if err := json.Unmarshal(raw, &a.body); err != nil {
		t.Fatalf("body %s: %v", raw, err)
	}
	return a
}

// invited invites email to client and returns the account id and the link's token.
func (s inviteServer) invited(t *testing.T, client, email string) (id uuid.UUID, token string) {
	t.Helper()
	a := s.invite(t, inviter, "k-"+email, inviteBody(client, email))
	a.want(t, http.StatusCreated, "")
	m := s.messages(t, email, 1)[0]
	if m["type"] != invitationType || variable(t, m, "display_name") != "Grace Hopper" ||
		!strings.Contains(variable(t, m, "link"), "/invitation#token=") {
		t.Fatalf("message of type %v; want the invitation, its link and the name", m["type"])
	}
	return uuid.MustParse(a.body["account_id"].(string)), linkToken(t, m)
}

func (s inviteServer) statusOf(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var st string
	if err := s.db.QueryRowContext(t.Context(), "SELECT status FROM accounts WHERE id = $1", id).Scan(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

// phoneCode returns the newest verification code sent to phone.
func (s inviteServer) phoneCode(t *testing.T, phone string) string {
	t.Helper()
	return variable(t, s.messages(t, phone, 1)[0], "code")
}

// TestInvitationsAPI runs invitations through serve, on one server for every subtest, each with
// addresses of its own.
func TestInvitationsAPI(t *testing.T) {
	logs := captureStdout(t)
	s := inviteServer{signInServer: signInServer{regServer: startRegServerEdit(t, withInviter,
		"AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100", "AUTH1_RATE_LIMITS_SIGN_IN_IP_LIMIT=1000",
		"AUTH1_RATE_LIMITS_SEND_IP_LIMIT=100", "AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=100",
		"AUTH1_RATE_LIMITS_RESUME_IP_LIMIT=100")}, v: apitest.New(t)}
	t.Run("T21", s.testT21)
	t.Run("Resume", s.testResume)
	t.Run("ScopeAndReplay", s.testScopeAndReplay)
	t.Run("ErrorRows", s.testErrorRows)
	t.Run("T9", func(t *testing.T) { s.testNoPersonalValue(t, logs) }) // last: over all of the above
}

// testT21 is T-21: under a policy that requires a phone the account stays pending until the phone
// is verified; then the required client enrols it before any session, the optional one signs it in.
func (s inviteServer) testT21(t *testing.T) {
	for client, phone := range map[string]string{"web": "+447400111001", "secure": "+447400111002"} {
		t.Run(client, func(t *testing.T) {
			email := "t21-" + client + "@example.org"
			id, token := s.invited(t, client, email)
			s.signIn(t, client, email, regPassword, "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")

			a := s.post(t, "/v1/invitations/accept", `{"token":"`+token+`","password":"`+regPassword+`","identifiers":{"phone":"`+phone+`"}}`)
			a.want(t, http.StatusOK, "")
			if p := fmt.Sprint(a.body["pending_types"]); p != "[phone]" {
				t.Errorf("pending %s; want the phone", p)
			}
			flowID, handle := a.body["flow_id"].(string), a.body["handle"].(string)
			complete := "/v1/registrations/" + flowID + "/complete"
			s.post(t, complete, `{"handle":"`+handle+`"}`).want(t, http.StatusConflict, "VERIFICATION_INCOMPLETE")
			if st := s.statusOf(t, id); st != "pending" {
				t.Fatalf("status %s before the phone is verified; want pending", st)
			}
			s.verify(t, flowID, handle, s.phoneCode(t, phone)).want(t, http.StatusOK, "")
			if st := s.statusOf(t, id); st != "pending" {
				t.Fatalf("status %s before completion; want pending", st)
			}

			done := s.post(t, complete, `{"handle":"`+handle+`"}`)
			sessions := s.count(t, "SELECT count(*) FROM sessions WHERE account_id = $1", id)
			if client == "secure" {
				done.want(t, http.StatusAccepted, "")
				if done.body["code"] != "MFA_ENROLMENT_REQUIRED" || sessions != 0 {
					t.Fatalf("complete %s with %d sessions; want enrolment and none (I-16)", done.raw, sessions)
				}
				s.checkEnrolled(t, s.enrol(t, done.body["handle"].(string), id), id, email)
			} else {
				done.want(t, http.StatusOK, "")
				if c := claims(t, done.body["access_token"].(string)); fmt.Sprint(c["roles"]) != "[user]" || c["sub"] != id.String() || sessions != 1 {
					t.Errorf("claims %v, %d sessions", c, sessions)
				}
			}
			if st := s.statusOf(t, id); st != "active" {
				t.Errorf("status %s; want active", st)
			}
			if evs := s.eventData(t, id, "account.registered"); len(evs) != 1 || evs[0]["client_id"] != "invitation" {
				t.Errorf("account.registered %v; want one, of an invitation", evs)
			}
		})
	}
}

// testResume: a person who lost the link resumes by the emailed resume link, which says that the
// invitation is not accepted; sign-in and completion are still refused, and the resumed flow
// accepts it (P-7, P-8).
func (s inviteServer) testResume(t *testing.T) {
	const email, phone = "lost@example.org", "+447400111003"
	id, _ := s.invited(t, "web", email)
	s.ageSends(t)
	s.post(t, "/v1/registrations/resume", `{"client_id":"web","identifier":{"type":"email","value":"`+email+`"}}`).
		want(t, http.StatusAccepted, "")
	resumes := resumeMessages(s.messages(t, email, 2))
	if len(resumes) != 1 {
		t.Fatalf("%d resume messages", len(resumes))
	}
	r := s.post(t, "/v1/verification-links/confirm", `{"token":"`+linkToken(t, resumes[0])+`"}`)
	r.want(t, http.StatusOK, "")
	if r.body["accepted"] != false || r.body["complete"] != false {
		t.Fatalf("resumed %v and %v; want accepted and complete false", r.body["accepted"], r.body["complete"])
	}
	flowID, handle := r.body["flow_id"].(string), r.body["handle"].(string)
	complete := "/v1/registrations/" + flowID + "/complete"
	s.signIn(t, "web", email, regPassword, "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
	s.post(t, complete, `{"handle":"`+handle+`"}`).want(t, http.StatusGone, "CHALLENGE_CLOSED")

	a := s.post(t, "/v1/invitations/accept", `{"flow_id":"`+flowID+`","handle":"`+handle+`","password":"`+regPassword+`","identifiers":{"phone":"`+phone+`"}}`)
	a.want(t, http.StatusOK, "")
	handle = a.body["handle"].(string)
	s.verify(t, flowID, handle, s.phoneCode(t, phone)).want(t, http.StatusOK, "")
	s.post(t, complete, `{"handle":"`+handle+`"}`).want(t, http.StatusOK, "")
	s.signIn(t, "web", email, regPassword, "").want(t, http.StatusOK, "")
	if st := s.statusOf(t, id); st != "active" {
		t.Errorf("status %s", st)
	}
}

// testScopeAndReplay: only a caller with accounts:invite invites, and a retried request answers
// the same and sends nothing more.
func (s inviteServer) testScopeAndReplay(t *testing.T) {
	const email = "replay@example.org"
	body := inviteBody("web", email)
	s.invite(t, ctlNone, "r-1", body).want(t, http.StatusForbidden, "CALLER_NOT_ALLOWED")
	first := s.invite(t, inviter, "r-1", body)
	first.want(t, http.StatusCreated, "")
	if _, ok := first.body["identifiers"]; ok || first.body["status"] != "pending" {
		t.Errorf("record %s; want a pending account without identifiers", first.raw)
	}
	if again := s.invite(t, inviter, "r-1", body); again.status != first.status || string(again.raw) != string(first.raw) {
		t.Errorf("replay %d %s; want the first answer", again.status, again.raw)
	}
	testRequestHashKeyed(t, s.db, "POST", "/v1/invitations", []byte(body))
	s.invite(t, inviter, "r-1", inviteBody("secure", email)).want(t, http.StatusUnprocessableEntity, "IDEMPOTENCY_KEY_REUSED")
	if n := s.count(t, "SELECT count(*) FROM outbox WHERE type = $1 AND subject = $2", invitationType, first.body["account_id"]); n != 1 {
		t.Errorf("%d messages; want 1", n)
	}
}

// testRequestHashKeyed: the stored hashes of the requests, which hold an address, cannot be made again
// without the MAC key, for a service's invitation as for a bootstrap's.
func testRequestHashKeyed(t *testing.T, db *sql.DB, method, path string, body []byte) {
	t.Helper()
	canonical, err := jcs.Transform(body)
	if err != nil {
		t.Fatal(err)
	}
	request := []byte(method + "\x00" + path + "\x00" + string(canonical))
	stored := func(hash []byte) (n int) {
		t.Helper()
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM idempotency_keys WHERE request_hash = $1", hash).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if plain := sha256.Sum256(request); stored(plain[:]) != 0 {
		t.Error("the request hash has no key")
	}
	if stored(exampleMAC(t).Request(request)) != 1 {
		t.Error("no request hash under the MAC key; the check would prove nothing")
	}
}

// testErrorRows: the refusals' statuses, a refused send's 429 leaving its key free (P-5), and the
// one answer of every closed invitation.
func (s inviteServer) testErrorRows(t *testing.T) {
	const email, taken, takenPhone = "rows@example.org", "rows-taken@example.org", "+447400111005"
	_, first := s.invited(t, "web", taken)
	a := s.post(t, "/v1/invitations/accept", `{"token":"`+first+`","password":"`+regPassword+`","identifiers":{"phone":"`+takenPhone+`"}}`)
	a.want(t, http.StatusOK, "")
	s.verify(t, a.body["flow_id"].(string), a.body["handle"].(string), s.phoneCode(t, takenPhone)).want(t, http.StatusOK, "")
	s.invite(t, inviter, "e-1", strings.Replace(inviteBody("web", email), `["user"]`, `["admin"]`, 1)).
		want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	s.invite(t, inviter, "e-2", strings.Replace(inviteBody("web", email), `["user"]`, `["root"]`, 1)).
		want(t, http.StatusUnprocessableEntity, "ROLE_UNKNOWN")
	s.invite(t, inviter, "e-3", inviteBody("web", taken)).want(t, http.StatusConflict, "IDENTIFIER_TAKEN")
	id, token := s.invited(t, "web", email)
	// links.invitation_ttl, not the 24 h of a verification link.
	if n := s.count(t, `SELECT count(*) FROM flows f JOIN challenges c ON c.flow_id = f.id WHERE f.account_id = $1
		AND f.expires_at > now() + interval '71 hours' AND c.expires_at > now() + interval '71 hours'`, id); n != 1 {
		t.Error("the invitation and its link do not live 72 h")
	}
	refused := s.invite(t, inviter, "e-4", inviteBody("web", email))
	refused.want(t, http.StatusTooManyRequests, "RESEND_TOO_SOON")
	if refused.header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	s.ageSends(t)
	s.invite(t, inviter, "e-4", inviteBody("web", email)).want(t, http.StatusCreated, "")

	accept := func(tok, password, phone string) answer {
		t.Helper()
		return s.post(t, "/v1/invitations/accept", `{"token":"`+tok+`","password":"`+password+`","identifiers":{"phone":"`+phone+`"}}`)
	}
	accept(token, "short", "+447400111004").want(t, http.StatusUnprocessableEntity, "PASSWORD_REJECTED")
	accept(token, regPassword, takenPhone).want(t, http.StatusConflict, "IDENTIFIER_TAKEN")
	body := `{"token":"` + token + `","password":"` + regPassword + `","identifiers":{"phone":"+447400111004"}}`
	s.postFrom(t, secureOrigin, "/v1/invitations/accept", body).want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
	s.postFrom(t, webOrigin, "/v1/invitations/accept", body).want(t, http.StatusOK, "")
	accept(token, regPassword, "+447400111004").want(t, http.StatusGone, "CHALLENGE_CLOSED")
	accept(strings.Repeat("x", 43), regPassword, "+447400111004").want(t, http.StatusGone, "CHALLENGE_CLOSED")
}

// testNoPersonalValue is T-9 over invitations: no value or secret of the tests above is in an
// outbox body, an audit row or a log line.
func (s inviteServer) testNoPersonalValue(t *testing.T, logs func() string) {
	var stored string
	if err := s.db.QueryRowContext(t.Context(), `SELECT (SELECT string_agg(body::text, ' ') FROM outbox) || ' ' ||
		(SELECT string_agg(a::text, ' ') FROM auth_audit a)`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	out := logs()
	if !strings.Contains(out, "/v1/invitations/accept") {
		t.Error("the log holds no invitation request; the check would prove nothing")
	}
	all := strings.ToLower(stored + out)
	for _, v := range []string{"@example.org", "4400111", "7400111", "Grace", "Hopper", regPassword, "#token="} {
		if strings.Contains(all, strings.ToLower(v)) {
			t.Errorf("%q is in the outbox, the audit or the logs", v)
		}
	}
}

// TestBootstrapThroughServe: two replicas on an empty database invite each address of the file
// once, and so does a restart (SDD D-11).
func TestBootstrapThroughServe(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile(filepath.Join(root, "config.example.yaml")) //nolint:gosec // the repository's example
	if err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(string(example), "allowed_roles: [user] ", "allowed_roles: [user, admin] ", 1)
	if cfg == string(example) {
		t.Fatal("the example's allowed_roles line changed; update the test")
	}
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(config, []byte(cfg), 0o600); err != nil { //nolint:gosec // a test file in a temporary directory
		t.Fatal(err)
	}
	dsn := pgtest.DSN(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	env := append(dsnEnv(t, dsn), promoteAtOnce,
		"AUTH1_BOOTSTRAP_EMAILS_FILE="+bootstrapFile(t, "# admins\nada@example.org\nalan@example.org\n"))
	invitations := func() (n int) {
		t.Helper()
		if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM challenge_sends s JOIN challenges c ON c.id = s.challenge_id
			WHERE c.purpose = 'invitation'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// ran waits until one of the replicas has finished its bootstrap.
	ran := func(t *testing.T, metrics ...string) {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			for _, m := range metrics {
				if _, body := get(t, m+"/metrics"); strings.Contains(body, `auth1_job_last_success_timestamp{job_name="bootstrap"`) {
					return
				}
			}
		}
		t.Fatal("no replica finished the bootstrap")
	}
	logs := captureStdout(t)
	t.Run("replicas", func(t *testing.T) {
		apiA, metricsA := startServeConfig(t, config, env)
		t.Chdir(filepath.Join(root, "cmd", "auth1")) // each start changes to the root from here
		apiB, metricsB := startServeConfig(t, config, env)
		ran(t, metricsA, metricsB)
		if n := invitations(); n != 2 {
			t.Fatalf("%d invitations; want one per address", n)
		}
		testRequestHashKeyed(t, db, "POST", "/v1/invitations",
			[]byte(`{"email":"ada@example.org","display_name":"ada","client_id":"web","roles":["admin"],"locale":"en"}`))
		// The logger redacts personal keys, so the line needs one that it does not.
		for _, want := range []string{`"line":2`, `"line":3`} {
			if !strings.Contains(logs(), want) {
				t.Errorf("the log does not name an invited address by %s", want)
			}
		}
		// Either replica's relay may send a message, so the two are read together.
		for _, name := range []string{"ada", "alan"} {
			var got []string
			for deadline := time.Now().Add(10 * time.Second); len(got) == 0 && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				for _, api := range []string{apiA, apiB} {
					_, body := get(t, api+"/dev/messages?to="+url.QueryEscape(name+"@example.org"))
					var page struct{ Messages []map[string]any }
					if err := json.Unmarshal([]byte(body), &page); err != nil {
						t.Fatal(err)
					}
					for _, m := range page.Messages {
						got = append(got, variable(t, m, "display_name"))
					}
				}
			}
			if len(got) != 1 || got[0] != name {
				t.Errorf("%s got %d messages, %q; want one, by the address's local part", name, len(got), got)
			}
		}
	})
	t.Run("restart", func(t *testing.T) {
		_, metrics := startServeConfig(t, config, env)
		ran(t, metrics)
		if n := invitations(); n != 2 {
			t.Errorf("%d invitations after a restart; want still 2", n)
		}
	})
}
