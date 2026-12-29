package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// retentionRows writes, for a horizon of days, rows named "<kind> old", two hours past it, and
// "<kind> new", two hours inside it. Each statement takes a name and an age as an interval.
var retentionRows = []struct {
	kind   string
	days   int
	insert string
}{
	{"account", 5, `WITH a AS (INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, created_at, updated_at)
			VALUES (gen_random_uuid(), 'deleted', now() - $2::interval, '\x00', 'en', $1, now(), now()) RETURNING id, status_changed_at)
		INSERT INTO flows (id, kind, account_id, client_id, expires_at, cancelled_at, close_reason, created_at)
		SELECT gen_random_uuid(), 'registration', id, 'web', now(), status_changed_at, 'expired', now() FROM a`},
	{"challenge", 20, `INSERT INTO challenges (id, flow_id, purpose, method, target_value, target_bidx, secret_mac, max_attempts, expires_at, closed_at, created_at)
		SELECT gen_random_uuid(), (SELECT id FROM flows WHERE client_id = 'recent'), 'resume', 'email_code', '\x00', convert_to($1, 'UTF8'), '\x00', 3, now(), now() - $2::interval, now()`},
	{"flow", 20, `INSERT INTO flows (id, kind, account_id, client_id, expires_at, completed_at, created_at)
		SELECT gen_random_uuid(), 'sign_in', id, $1, now(), now() - $2::interval, now() FROM accounts WHERE registered_via = 'live'`},
	{"revoked session", 60, `INSERT INTO sessions (id, account_id, client_id, amr, auth_time, created_at, last_used_at, idle_expires_at, absolute_expires_at, revoked_at)
		SELECT gen_random_uuid(), id, $1, '{pwd}', now(), now(), now(), now(), now(), now() - $2::interval FROM accounts WHERE registered_via = 'live'`},
	{"expired session", 60, `INSERT INTO sessions (id, account_id, client_id, amr, auth_time, created_at, last_used_at, idle_expires_at, absolute_expires_at)
		SELECT gen_random_uuid(), id, $1, '{pwd}', now(), now(), now(), now() - $2::interval, now() FROM accounts WHERE registered_via = 'live'`},
	{"key", 2, `INSERT INTO idempotency_keys (caller, key, request_hash, created_at) VALUES ('service:a', $1, '\x00', now() - $2::interval)`},
	{"outbox", 10, `INSERT INTO outbox (id, destination, type, body, created_at, next_attempt_at, published_at)
		VALUES (gen_random_uuid(), 'delivery', $1::text, jsonb_build_object('request_id', $1::text), now(), now(), now() - $2::interval)`},
	{"throttle", 90, `INSERT INTO sign_in_throttles (account_id, bucket, updated_at)
		SELECT id, $1, now() - $2::interval FROM accounts WHERE registered_via = 'live'`},
	// An assertion's row goes as soon as it expires.
	{"assertion", 0, `INSERT INTO client_assertions (client_id, jti, expires_at) VALUES ('billing', $1, now() - $2::interval)`},
	{"audit", 40, `INSERT INTO auth_audit (at, actor_kind, action, outcome, ip) VALUES (now() - $2::interval, 'system', $1, 'success', '192.0.2.1')`},
	{"user agent", 40, `INSERT INTO sessions (id, account_id, client_id, amr, auth_time, user_agent, created_at, last_used_at, idle_expires_at, absolute_expires_at)
		SELECT gen_random_uuid(), id, 'ua', '{pwd}', now(), $1, now(), now() - $2::interval, now() + interval '1 day', now() + interval '1 day'
		FROM accounts WHERE registered_via = 'live'`},
}

// retentionLeft names the rows that retentionRows wrote and that are still there, uncleared.
const retentionLeft = `SELECT coalesce(string_agg(n, ',' ORDER BY n), '') FROM (
	SELECT registered_via FROM accounts UNION ALL SELECT convert_from(target_bidx, 'UTF8') FROM challenges UNION ALL SELECT client_id FROM flows
	UNION ALL SELECT client_id FROM sessions UNION ALL SELECT key FROM idempotency_keys UNION ALL SELECT type FROM outbox
	UNION ALL SELECT bucket FROM sign_in_throttles UNION ALL SELECT jti FROM client_assertions
	UNION ALL SELECT action FROM auth_audit WHERE ip IS NOT NULL UNION ALL SELECT user_agent FROM sessions WHERE user_agent IS NOT NULL
	) x(n) WHERE n LIKE '% old' OR n LIKE '% new'`

// retentionEnviron sets each configured horizon to the days of retentionRows. They all differ, as the
// defaults do not, so that a horizon used for another kind shows.
var retentionEnviron = []string{
	"AUTH1_RETENTION_EXPIRED_REGISTRATIONS=120h", "AUTH1_RETENTION_CLOSED_CHALLENGES=480h", "AUTH1_RETENTION_REVOKED_SESSIONS=1440h",
	"AUTH1_RETENTION_IDEMPOTENCY_KEYS=48h", "AUTH1_RETENTION_PUBLISHED_OUTBOX=240h", "AUTH1_RETENTION_AUDIT_CLIENT_DETAILS=960h",
}

// TestServeRetentionJobs checks through serve and its scheduler that the purge, the detail clearing
// and the partition job run, that each configured horizon reaches its own kind of row, and that
// each job records auth1_job_last_success_timestamp.
func TestServeRetentionJobs(t *testing.T) {
	s := startRegServerWith(t, []func(*serveDeps){fastJobs}, retentionEnviron...)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatalf("%v in %s", err, query)
		}
	}
	exec(`DO $$ BEGIN
		EXECUTE format('CREATE TABLE auth_audit_old PARTITION OF auth_audit FOR VALUES FROM (''2020-01-01+00'') TO (%L)',
			date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC');
		GRANT SELECT, INSERT, UPDATE (ip, user_agent) ON auth_audit_old TO auth1_app;
	END $$`)
	exec(`WITH a AS (INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, created_at, updated_at)
			VALUES (gen_random_uuid(), 'active', now(), '\x00', 'en', 'live', now(), now()) RETURNING id)
		INSERT INTO flows (id, kind, account_id, client_id, expires_at, completed_at, created_at)
		SELECT gen_random_uuid(), 'sign_in', id, 'recent', now(), now(), now() FROM a`)
	var want []string
	for _, r := range retentionRows {
		exec(r.insert, r.kind+" new", fmt.Sprintf("%d hours", r.days*24-2))
		exec(r.insert, r.kind+" old", fmt.Sprintf("%d hours", r.days*24+2))
		want = append(want, r.kind+" new")
	}
	slices.Sort(want)

	read := func(query string) (out string) {
		t.Helper()
		if err := s.db.QueryRowContext(t.Context(), query).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const ahead = `SELECT coalesce(to_regclass('auth_audit_' || to_char(date_trunc('month', now() AT TIME ZONE 'UTC') + interval '2 months', 'YYYY_MM'))::text, '')`
	deadline := time.Now().Add(15 * time.Second)
	for {
		left, partition := read(retentionLeft), read(ahead)
		_, metrics := get(t, s.metrics+"/metrics")
		var missing []string
		for _, job := range []string{"purge", "audit-detail-clearing", "audit-partitions"} {
			if !strings.Contains(metrics, `auth1_job_last_success_timestamp{job_name="`+job+`"`) {
				missing = append(missing, job)
			}
		}
		if left == strings.Join(want, ",") && partition != "" && len(missing) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("left %q, want %q; partition two months ahead %q; no success from %q", left, want, partition, missing)
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // a few more runs take nothing else
	if left := read(retentionLeft); left != strings.Join(want, ",") {
		t.Errorf("later runs left %q, want %q", left, want)
	}
}
