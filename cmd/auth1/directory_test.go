package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// The directory callers: full holds directory:read and directory:read:identifiers, plain only
// directory:read, and none neither.
const (
	dirFull  = "spiffe://cluster.local/ns/test/sa/support"
	dirPlain = "spiffe://cluster.local/ns/test/sa/reports"
	dirNone  = "spiffe://cluster.local/ns/test/sa/notifier"
)

// withDirectoryCallers adds the three callers to the example's service_auth.callers.
func withDirectoryCallers(t *testing.T, cfg string) string {
	t.Helper()
	const line = "  callers:                                # scopes by service identity; no default\n"
	if !strings.Contains(cfg, line) {
		t.Fatalf("the example has no %q; update the test", line)
	}
	return strings.Replace(cfg, line, line+
		"    - identity: "+dirFull+"\n      scopes: [directory:read, directory:read:identifiers]\n"+
		"    - identity: "+dirPlain+"\n      scopes: [directory:read]\n"+
		"    - identity: "+dirNone+"\n      scopes: [delivery:resolve]\n", 1)
}

// startDirServer is serve with the directory callers.
func startDirServer(t *testing.T) regServer {
	t.Helper()
	return startRegServerEdit(t, withDirectoryCallers)
}

// seedID is an identifier of a seeded account.
type seedID struct {
	value    string // normalised
	verified bool
}

// seed stores an account in SQL, as the repository would, without the cost of a registration's
// password hash: the display name and identifier values sealed with the example's field keyring,
// the values indexed with its blind-index key, a placeholder password (I-17) and roles. It returns
// the account's id.
func seed(t *testing.T, s regServer, status string, roles []string, ids map[string]seedID) uuid.UUID {
	t.Helper()
	// serve may have changed the directory; the repository is two up from this file.
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	key, err := crypto.LoadKeyFile(filepath.Join(filepath.Dir(file), "..", "..", "testdata/example/secrets/fields/bidx.key"))
	if err != nil {
		t.Fatal(err)
	}
	bidx, err := crypto.NewBlindIndex(key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	id := uuid.Must(uuid.NewV7())
	name, err := s.fc.Seal(app.NewPlace("accounts", "display_name", id), []byte("Seeded "+status))
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, created_at, updated_at)
		VALUES ($1, $2, now(), $3, 'en', 'web', now(), now())`, id, status, name)
	exec(`INSERT INTO password_credentials (account_id, hash, pepper_kid, changed_at)
		VALUES ($1, '$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA', '1', now())`, id)
	for _, r := range roles {
		exec("INSERT INTO account_roles (account_id, role, granted_at) VALUES ($1, $2, now())", id, r)
	}
	for typ, v := range ids {
		iid := uuid.Must(uuid.NewV7())
		value, err := s.fc.Seal(app.NewPlace("identifiers", "value", iid), []byte(v.value))
		if err != nil {
			t.Fatal(err)
		}
		index, err := bidx.Compute(typ, []byte(v.value))
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO identifiers (id, account_id, type, value, value_bidx, verified_at, created_at)
			VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN now() END, now())`, iid, id, typ, value, index, v.verified)
	}
	return id
}

// lastAuditID is the highest auth_audit id so far, 0 for none.
func lastAuditID(t *testing.T, s regServer) int64 {
	t.Helper()
	var n int64
	if err := s.db.QueryRowContext(t.Context(), "SELECT coalesce(max(id), 0) FROM auth_audit").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// dirClient calls the directory of the server at api, checking each exchange with one contract
// validator: building one takes over a second under -race, too long to repeat per call.
type dirClient struct {
	api string
	v   *apitest.Validator
}

func newDirClient(t *testing.T, api string) dirClient {
	t.Helper()
	return dirClient{api: api, v: apitest.New(t)}
}

// call posts body to the directory operation op as the mesh identity (from the loopback sidecar),
// or with the bearer token when identity starts with "Bearer ", and checks the exchange against
// the contract.
func (c dirClient) call(t *testing.T, identity, op, body string) answer {
	t.Helper()
	api := c.api
	build := func(base string) *http.Request {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/v1/directory/accounts/"+op,
			strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Auth1-Actor", "staff:7f3c")
		if tok, ok := strings.CutPrefix(identity, "Bearer "); ok {
			req.Header.Set("Authorization", "Bearer "+tok)
		} else {
			req.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+identity)
		}
		return req
	}
	resp, err := http.DefaultClient.Do(build(api))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	c.v.Check(t, build(""), resp)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: resp.StatusCode, header: resp.Header, raw: raw}
	if err := json.Unmarshal(raw, &a.body); err != nil {
		t.Fatalf("directory %s: body %s: %v", op, raw, err)
	}
	return a
}

// pendingWithUnverifiedPhone registers an account with an email and a phone and verifies the
// email only, through its link. It returns the account's id.
func pendingWithUnverifiedPhone(t *testing.T, s regServer, email, phone string) string {
	t.Helper()
	flowID, _ := s.register(t, `{"email":"`+email+`","phone":"`+phone+`"}`)
	link := linkToken(t, s.messages(t, strings.ToLower(email), 1)[0])
	s.post(t, "/v1/verification-links/confirm", `{"token":"`+link+`"}`).want(t, http.StatusOK, "")
	var id string
	if err := s.db.QueryRowContext(t.Context(), "SELECT account_id FROM flows WHERE id = $1", flowID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// accounts returns the answer's accounts.
func (a answer) accounts(t *testing.T) []map[string]any {
	t.Helper()
	raw, ok := a.body["accounts"].([]any)
	if !ok {
		t.Fatalf("answer %s has no accounts", a.raw)
	}
	out := make([]map[string]any, len(raw))
	for i, r := range raw {
		out[i] = r.(map[string]any)
	}
	return out
}

// TestDirectoryAPI runs the directory through serve, on one server for every subtest (each serve
// start and registration costs seconds under -race, and cmd/auth1 is near go test's 10-minute
// limit). Subtests keep to their own accounts: by id, by a role of their own, or by audit id.
func TestDirectoryAPI(t *testing.T) {
	s := startDirServer(t)
	dir := newDirClient(t, s.api)

	// T-11, first half: a phone only unverified finds nothing, while the account's verified email
	// finds it, with values for a caller allowed them. The account comes from a real registration,
	// so the unverified phone is what the flow leaves.
	t.Run("T-11 search by an unverified phone", func(t *testing.T) {
		id := pendingWithUnverifiedPhone(t, s, "Ada@Example.org", "+44 7400 123456")

		a := dir.call(t, dirFull, "search", `{"identifier":{"type":"phone","value":"+44 7400 123456"}}`)
		a.want(t, http.StatusOK, "")
		if got := a.accounts(t); len(got) != 0 {
			t.Errorf("search by an unverified phone found %v", got)
		}

		a = dir.call(t, dirFull, "search", `{"identifier":{"type":"email","value":" ADA@example.org "}}`)
		a.want(t, http.StatusOK, "")
		got := a.accounts(t)
		if len(got) != 1 || got[0]["account_id"] != id || got[0]["status"] != "pending" {
			t.Fatalf("search by the verified email = %s", a.raw)
		}
		ids, _ := got[0]["identifiers"].([]any)
		values := map[string]any{}
		for _, i := range ids {
			m := i.(map[string]any)
			values[m["type"].(string)] = m["value"]
			if m["type"] == "phone" && m["verified"] != false {
				t.Errorf("phone identifier %v, want unverified", m)
			}
		}
		if values["email"] != "ada@example.org" || values["phone"] != "+447400123456" {
			t.Errorf("identifier values = %v", values)
		}

		a = dir.call(t, dirFull, "search", `{"identifier":{"type":"email","value":"not an address"}}`)
		a.want(t, http.StatusOK, "")
		if got := a.accounts(t); len(got) != 0 {
			t.Errorf("a value that does not normalise found %v", got)
		}
	})

	// T-11, second half: without directory:read:identifiers, no operation answers a record with
	// identifiers.
	t.Run("T-11 without directory:read:identifiers", func(t *testing.T) {
		id := seed(t, s, "active", []string{"plain_only"}, map[string]seedID{
			"email": {"bob@example.org", true}, "phone": {"+447400123457", true},
		})
		for op, body := range map[string]string{
			"batch-get": `{"ids":["` + id.String() + `"]}`,
			"search":    `{"identifier":{"type":"email","value":"bob@example.org"}}`,
			"list":      `{"roles":["plain_only"]}`,
		} {
			a := dir.call(t, dirPlain, op, body)
			a.want(t, http.StatusOK, "")
			got := a.accounts(t)
			if len(got) != 1 || got[0]["account_id"] != id.String() {
				t.Fatalf("%s: %s", op, a.raw)
			}
			if _, ok := got[0]["identifiers"]; ok || strings.Contains(string(a.raw), "bob@example.org") ||
				strings.Contains(string(a.raw), "7400123457") {
				t.Errorf("%s: a record with identifiers without the scope: %s", op, a.raw)
			}
		}
		// The same account, for the caller with the scope, has its values: the difference is the
		// scope alone.
		a := dir.call(t, dirFull, "batch-get", `{"ids":["`+id.String()+`"]}`)
		if !strings.Contains(string(a.raw), "bob@example.org") {
			t.Errorf("with the scope: %s", a.raw)
		}
	})

	// Paging, then a cursor reused with other filters: VALIDATION_FAILED on cursor.
	t.Run("list paging and a cursor with other filters", func(t *testing.T) {
		var want []string
		for range 5 {
			want = append(want, seed(t, s, "active", []string{"pager"}, nil).String())
		}
		var got, cursors []string
		body := `{"roles":["pager"],"limit":2}`
		for page := 0; page < 5; page++ {
			a := dir.call(t, dirPlain, "list", body)
			a.want(t, http.StatusOK, "")
			for _, acc := range a.accounts(t) {
				got = append(got, acc["account_id"].(string))
			}
			next, _ := a.body["next_cursor"].(string)
			if next == "" {
				break
			}
			cursors = append(cursors, next)
			body = `{"roles":["pager"],"limit":2,"cursor":"` + next + `"}`
		}
		if strings.Join(got, ",") != strings.Join(want, ",") || len(cursors) != 2 {
			t.Fatalf("listed %v with %d cursors; want %v in three pages", got, len(cursors), want)
		}

		a := dir.call(t, dirPlain, "list", `{"roles":["pager"],"statuses":["active"],"limit":2,"cursor":"`+cursors[0]+`"}`)
		a.want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
		if !strings.Contains(string(a.raw), `"field":"cursor"`) {
			t.Errorf("refusal %s does not name the cursor", a.raw)
		}
		dir.call(t, dirPlain, "list", `{"roles":["pager"],"cursor":"`+cursors[0]+`x"}`).
			want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	})

	// One auth_audit row per call, with the caller, the actor and the count, and no identifier
	// value, search term or account id anywhere in the row.
	t.Run("audit", func(t *testing.T) {
		id := seed(t, s, "active", []string{"audited"}, map[string]seedID{"email": {"carol@example.org", true},
			"phone": {"+447400123458", false}})
		from := lastAuditID(t, s)
		dir.call(t, dirFull, "batch-get", `{"ids":["`+id.String()+`","0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b"]}`).want(t, http.StatusOK, "")
		dir.call(t, dirFull, "search", `{"identifier":{"type":"email","value":"carol@example.org"}}`).want(t, http.StatusOK, "")
		dir.call(t, dirPlain, "list", `{"roles":["audited"],"limit":5}`).want(t, http.StatusOK, "")
		dir.call(t, dirPlain, "list", `{"cursor":"bad"}`).want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")

		rows, err := s.db.QueryContext(t.Context(), `SELECT row_to_json(a)::text FROM auth_audit a
			WHERE id > $1 AND action LIKE 'directory_%' ORDER BY id`, from)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var got []map[string]any
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				t.Fatal(err)
			}
			for _, leak := range []string{"carol", "example.org", "7400123458", "audited", id.String()} {
				if strings.Contains(raw, leak) {
					t.Errorf("audit row holds %q: %s", leak, raw)
				}
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(raw), &m); err != nil {
				t.Fatal(err)
			}
			got = append(got, m)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		type row struct{ action, actor, outcome, details string }
		want := []row{
			{"directory_batch_get", dirFull, "success", `{"count":1,"not_found":1,"requested":2,"values":true}`},
			{"directory_search", dirFull, "success", `{"count":1,"values":true}`},
			{"directory_list", dirPlain, "success", `{"count":1,"values":false}`},
			{"directory_list", dirPlain, "failure", `{"code":"VALIDATION_FAILED"}`},
		}
		if len(got) != len(want) {
			t.Fatalf("%d directory audit rows; want %d: %v", len(got), len(want), got)
		}
		for i, w := range want {
			g := got[i]
			details, _ := json.Marshal(g["details"])
			if g["action"] != w.action || g["actor_kind"] != "service" || g["actor_id"] != w.actor ||
				g["on_behalf"] != "staff:7f3c" || g["outcome"] != w.outcome || string(details) != w.details || g["account_id"] != nil {
				t.Errorf("row %d = %v; want %+v", i, g, w)
			}
		}
	})

	// A caller without directory:read is refused before the directory, which audits nothing.
	t.Run("scope", func(t *testing.T) {
		from := lastAuditID(t, s)
		dir.call(t, dirNone, "list", `{}`).want(t, http.StatusForbidden, "CALLER_NOT_ALLOWED")
		var n int
		if err := s.db.QueryRowContext(t.Context(),
			"SELECT count(*) FROM auth_audit WHERE id > $1 AND action LIKE 'directory_%'", from).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("%d directory audit rows for a refused caller", n)
		}
	})
}

// TestDirectoryAPIClientCredentials: a client-credentials token with directory:read reads the
// directory, without values, audited under the client id.
func TestDirectoryAPIClientCredentials(t *testing.T) {
	s := startCCServer(t, "")
	id := seed(t, s.regServer, "active", []string{"user"}, map[string]seedID{"email": {"dora@example.org", true}})
	dir := newDirClient(t, s.api)
	form := assertionForm(s.client.Mint(t, tokenEndpoint, time.Now()))
	form.Set("scope", "directory:read")
	tok := s.token(t, form)
	tok.want(t, http.StatusOK, "")
	a := dir.call(t, "Bearer "+tok.body["access_token"].(string), "batch-get", `{"ids":["`+id.String()+`"]}`)
	a.want(t, http.StatusOK, "")
	if got := a.accounts(t); len(got) != 1 || got[0]["identifiers"] != nil || got[0]["status"] != "active" {
		t.Errorf("batch-get = %s", a.raw)
	}
	var actor string
	if err := s.db.QueryRowContext(t.Context(),
		"SELECT actor_id FROM auth_audit WHERE action = 'directory_batch_get'").Scan(&actor); err != nil || actor != "reports" {
		t.Errorf("audit actor = %q, %v; want reports", actor, err)
	}
}
