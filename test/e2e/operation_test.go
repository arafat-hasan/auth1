//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// image runs the auth1 image on config.example.yaml, which is a production configuration, with the
// settings, and returns all it wrote and whether it ended well. Nothing it needs is there, so a serve
// that gets past its configuration fails as well.
func image(t *testing.T, args []string, settings ...string) (string, bool) {
	t.Helper()
	root, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	name := "auth1:" + s.project
	for _, e := range s.env {
		if v, ok := strings.CutPrefix(e, "AUTH1_IMAGE="); ok {
			name = v
		}
	}
	run := []string{"run", "--rm", "--network", "none", "--workdir", "/etc/auth1",
		"--volume", filepath.Join(root, "config.example.yaml") + ":/etc/auth1/config.yaml:ro",
		"--volume", filepath.Join(root, "testdata") + ":/etc/auth1/testdata:ro"}
	for _, set := range settings {
		run = append(run, "--env", set)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	out, err := s.docker(ctx, append(append(run, name), args...)...)
	if ctx.Err() != nil {
		t.Fatalf("still running after a minute: %v", err)
	}
	if err != nil {
		return out + err.Error(), false
	}
	return out, true
}

// TestT17StartUpFloors: in production auth1 does not start with the capture adapter, with no
// service_auth or with a setting on the wrong side of its floor, and says which key it is.
func TestT17StartUpFloors(t *testing.T) {
	t.Parallel()
	config := []string{"--config", "config.yaml"}
	if out, ok := image(t, append([]string{"config", "check"}, config...)); !ok {
		t.Fatalf("the configuration is refused with nothing changed: %s", out)
	}
	// Each value is the nearest one refused (TDD-08 §3.1).
	for key, value := range map[string]string{
		"delivery.adapter":                          "capture",
		"service_auth.mode":                         "",
		"tokens.access_ttl":                         "15m1s",
		"tokens.refresh_reuse_grace":                "61s",
		"passwords.min_length":                      "7",
		"passwords.max_length":                      "63",
		"passwords.argon2.memory":                   "18MiB",
		"passwords.argon2.iterations":               "1",
		"otp.length":                                "5",
		"otp.max_attempts":                          "6",
		"mfa.totp.skew_steps":                       "3",
		"links.reset_ttl":                           "2h1s",
		"service_auth.client_credentials.token_ttl": "15m1s",
	} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			setting := "AUTH1_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_")) + "=" + value
			out, ok := image(t, append([]string{"serve"}, config...), setting)
			if ok || !strings.Contains(out, "configuration has 1 problem") || !strings.Contains(out, "- "+key+": ") {
				t.Errorf("serve with %s: ended well %t:\n%s\nwant a refusal that names %s alone", setting, ok, out, key)
			}
		})
	}
}

// versions returns the accountversions of the account's events: those written, and those the
// consumer has, in the order they came.
func (c *client) versions(account string) (written, arrived []int64) {
	c.Helper()
	rows, err := s.db.QueryContext(c.Context(),
		"SELECT account_version FROM outbox WHERE destination = 'event' AND subject = $1 ORDER BY account_version", account)
	if err != nil {
		c.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var v int64
		if err := rows.Scan(&v); err != nil {
			c.Fatal(err)
		}
		written = append(written, v)
	}
	if err := rows.Err(); err != nil {
		c.Fatal(err)
	}
	for _, e := range s.events.of(c.T, account) {
		arrived = append(arrived, e.Version)
	}
	return written, arrived
}

// TestT29EventOrder: with two replicas that change the same accounts at once, and both publish, the
// events of each account arrive in the order of accountversion. A parked event holds back the later
// ones of its own account, until an operator retries it, and nobody else's.
func TestT29EventOrder(t *testing.T) {
	t.Parallel()
	s.replicaB.Lock()
	defer s.replicaB.Unlock()
	c := newClient(t)
	const accounts, changes = 5, 12
	people := make([]string, accounts)
	for i := range people {
		people[i] = c.register(false).id
	}
	// Before the first account's first event there is a version free, since the steps of a registration
	// that emit nothing move it too.
	held := people[0]
	parked := one[string](c, `INSERT INTO outbox (id, destination, subject, account_version, type, body, created_at,
			attempts, next_attempt_at, parked_at, last_error)
		SELECT gen_random_uuid(), destination, subject, account_version - 1, type, body, created_at, 10, now(), now(), 'e2e'
		FROM outbox WHERE destination = 'event' AND subject = $1 ORDER BY account_version LIMIT 1 RETURNING id`, held)
	before, _ := c.versions(held)

	var wg sync.WaitGroup
	for _, id := range people {
		for i, r := range []*replica{s.a, s.b} {
			wg.Go(func() {
				on := c.at(r)
				for n := range changes {
					status := []string{"suspended", "active", "banned"}[(n+i)%3]
					if a := on.setStatus(id, status); a.status != http.StatusOK {
						t.Errorf("%s on %s: %d %s", status, r.service, a.status, a.raw)
					}
				}
			})
		}
	}
	wg.Wait()
	if t.Failed() {
		return
	}

	check := func(id string) {
		t.Helper()
		var written, arrived []int64
		eventually(t, sendLimit, "every event of "+id+" on the broker", func() bool {
			written, arrived = c.versions(id)
			return len(arrived) >= len(written)
		})
		if len(written) < changes || !slices.Equal(arrived, written) {
			t.Errorf("the events of %s came as %v; written %v", id, arrived, written)
		}
	}
	for _, id := range people[1:] {
		check(id)
	}
	// Those came after the held account's were due, and not one of its has been tried.
	const waiting = `SELECT count(*) FROM outbox WHERE destination = 'event' AND subject = $1
		AND published_at IS NULL AND parked_at IS NULL AND attempts = 0`
	written, _ := c.versions(held)
	if n := one[int](c, waiting, held); n != len(written)-len(before) || n == 0 {
		t.Errorf("%d events wait behind the parked one; want %d", n, len(written)-len(before))
	}

	operator := func(args ...string) string {
		return mustCompose(t, append(append([]string{"exec", "-T", "auth1", "/auth1", "outbox"}, args...),
			"--config", "/etc/e2e/config.yaml", "--actor", "e2e")...)
	}
	if out := operator("list", "--parked"); !strings.Contains(out, parked) {
		t.Errorf("the operator's list has no %s:\n%s", parked, out)
	}
	operator("retry", parked)
	eventually(t, sendLimit, "the events held back on the broker", func() bool {
		_, arrived := c.versions(held)
		return len(arrived) == len(written)
	})
	// The two that came before the row was parked, then the rest in order.
	_, arrived := c.versions(held)
	published := slices.DeleteFunc(slices.Clone(before), func(v int64) bool { return v == before[0] })
	if want := slices.Concat(published, before[:1], written[len(before):]); !slices.Equal(arrived, want) {
		t.Errorf("the events came as %v; want %v", arrived, want)
	}
}

// TestT35CopiedCiphertext: a value sealed for one row cannot be read in another.
func TestT35CopiedCiphertext(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	named := func(name string) *person {
		p := c.register(false)
		c.me(http.MethodPatch, "/v1/me", p.token, obj{"display_name": name}).want(http.StatusOK, "")
		return p
	}
	theirs, own := "Theirs "+random(4), "Own "+random(4)
	other, p := named(theirs), named(own)
	put := func(from []byte) { c.exec("UPDATE accounts SET display_name = $2 WHERE id = $1", p.id, from) }
	sealed := func(id string) []byte { return one[[]byte](c, "SELECT display_name FROM accounts WHERE id = $1", id) }
	mine := sealed(p.id)

	put(sealed(other.id))
	a := c.me(http.MethodGet, "/v1/me", p.token, nil).want(http.StatusServiceUnavailable, "UNAVAILABLE")
	if strings.Contains(string(a.raw), theirs) || strings.Contains(string(a.raw), own) {
		t.Errorf("%s; want no name", a.raw)
	}
	put(mine)
	if a := c.me(http.MethodGet, "/v1/me", p.token, nil).want(http.StatusOK, ""); a.body["display_name"] != own {
		t.Errorf("%s; want %s", a.raw, own)
	}
}
