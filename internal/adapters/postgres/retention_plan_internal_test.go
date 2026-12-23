package postgres

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// retentionSeed fills every table a retention statement reads, spread over 400 days, so that the
// planner chooses between an index and a scan as it would on a real database.
const retentionSeed = `
CREATE TEMP TABLE g AS SELECT n, now() - n * interval '29 minutes' AS at FROM generate_series(1, 20000) n;
INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, created_at, updated_at)
	SELECT gen_random_uuid(), CASE WHEN n % 20 = 0 THEN 'deleted' ELSE 'active' END, at, '\x00', 'en', 'web', at, at FROM g;
INSERT INTO flows (id, kind, account_id, client_id, expires_at, completed_at, cancelled_at, close_reason, created_at)
	SELECT gen_random_uuid(), CASE status WHEN 'deleted' THEN 'registration' ELSE 'sign_in' END, id, 'web', created_at,
		CASE status WHEN 'active' THEN created_at END, CASE status WHEN 'deleted' THEN created_at END,
		CASE status WHEN 'deleted' THEN 'expired' END, created_at FROM accounts;
INSERT INTO challenges (id, flow_id, purpose, method, target_value, target_bidx, secret_mac, max_attempts, expires_at, closed_at, created_at)
	SELECT gen_random_uuid(), id, 'resume', 'email_code', '\x00', '\x00', '\x00', 3, created_at, created_at, created_at FROM flows;
INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at) SELECT id, 1, '\x00', created_at FROM challenges;
INSERT INTO sessions (id, account_id, client_id, amr, auth_time, user_agent, created_at, last_used_at, idle_expires_at, absolute_expires_at, revoked_at)
	SELECT gen_random_uuid(), id, 'web', '{pwd}', created_at, 'ua', created_at, created_at, created_at, created_at,
		CASE WHEN status_changed_at > now() - interval '200 days' THEN created_at END FROM accounts;
INSERT INTO refresh_tokens (token_hash, session_id, issued_at) SELECT sha256(id::text::bytea), id, created_at FROM sessions;
INSERT INTO sign_in_throttles (account_id, bucket, updated_at) SELECT id, 'untrusted', created_at FROM accounts;
INSERT INTO sms_budget (hour, sent) SELECT at, 1 FROM g;
INSERT INTO client_assertions (client_id, jti, expires_at) SELECT 'billing', n::text, at FROM g;
INSERT INTO idempotency_keys (caller, key, request_hash, created_at) SELECT 'service:a', n::text, '\x00', at FROM g;
INSERT INTO outbox (id, destination, type, body, created_at, next_attempt_at, published_at)
	SELECT gen_random_uuid(), 'delivery', 'x', jsonb_build_object('request_id', n), at, at, at FROM g;
CREATE TABLE auth_audit_old PARTITION OF auth_audit FOR VALUES FROM ('2020-01-01') TO ('2020-07-01');
INSERT INTO auth_audit (at, actor_kind, action, outcome, ip, user_agent)
	SELECT timestamptz '2020-01-02' + n * interval '10 minutes', 'system', 'x', 'success', '192.0.2.1', 'ua' FROM g;
ANALYZE;`

// retentionStatement is a statement of the retention store and the index on its cut-off column.
type retentionStatement struct{ name, query, index string }

// retentionStatements are all of them.
func retentionStatements() []retentionStatement {
	return []retentionStatement{
		{"idempotency keys", purgeIdempotencyKeys, "idempotency_keys_created"},
		{"client assertions", purgeClientAssertions, "client_assertions_expiry"},
		{"outbox", purgeOutbox, "outbox_published"},
		{"throttles", purgeThrottles, "sign_in_throttles_updated"},
		{"sms budget", purgeSMSBudget, "sms_budget_pkey"},
		{"challenges", purgeChallenges, "challenges_closed"},
		{"revoked sessions", purgeRevokedSessions, "sessions_revoked"},
		{"expired sessions", purgeExpiredSessions, "sessions_expiry"},
		{"flows", lockDueFlows, "flows_closed"},
		{"accounts", lockDueAccounts, "flows_closed"},
		{"audit details", clearAuditDetails, "auth_audit_old_at_idx"},
		{"session user agents", clearSessionUserAgents, "sessions_user_agent"},
	}
}

// TestRetentionPlans checks that each statement finds its rows through the index on its cut-off
// column and scans no table (TDD-01 §5), with sequential scans allowed, on seeded tables.
func TestRetentionPlans(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(path, []byte(pgtest.DSN(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := Open(config.Database{DSNFile: config.NewSecretFile(path), MaxConns: 1, AcquireTimeout: 5 * time.Second}, config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(t.Context(), retentionSeed); err != nil {
		t.Fatal(err)
	}
	for _, s := range retentionStatements() {
		plan := explainRetention(t, db, s.query)
		if !strings.Contains(plan, s.index) || strings.Contains(plan, "Seq Scan") {
			t.Errorf("%s: want a plan on %s with no sequential scan, got\n%s", s.name, s.index, plan)
		}
	}
}

// explainRetention is the plan of a retention statement for a batch of 500 older than 300 days.
func explainRetention(t *testing.T, db *bun.DB, query string) string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "EXPLAIN "+query, (300 * 24 * time.Hour).Microseconds(), 500)
	if err != nil {
		t.Fatalf("%v in %s", err, query)
	}
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return plan.String()
}
