package postgres_test

import (
	"testing"
)

// auditRow writes an audit row of the given age in days, with an IP and a user agent.
func (e *retentionEnv) auditRow(t *testing.T, action string, days int) {
	t.Helper()
	e.exec(t, `INSERT INTO auth_audit (at, actor_kind, actor_id, action, outcome, client_id, ip, user_agent, details)
		VALUES (now() - ? * interval '1 day', 'system', 'x', ?, 'success', 'web', '192.0.2.1', 'ua', '{"k": 1}')`, days, action)
}

// oldPartition attaches a partition for the audit rows before this month, with the grants of
// auth_audit_create_partitions.
func (e *retentionEnv) oldPartition(t *testing.T) {
	t.Helper()
	e.exec(t, `DO $$ BEGIN
		EXECUTE format('CREATE TABLE auth_audit_old PARTITION OF auth_audit FOR VALUES FROM (''2020-01-01+00'') TO (%L)',
			date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC');
		REVOKE ALL ON auth_audit_old FROM PUBLIC, auth1_app;
		GRANT SELECT, INSERT ON auth_audit_old TO auth1_app;
		GRANT UPDATE (ip, user_agent) ON auth_audit_old TO auth1_app;
	END $$`)
}

// TestClearAuditDetails checks that the clearing nulls ip and user_agent of the rows past the
// horizon, touches no other column and no newer row, and deletes nothing (I-11).
func TestClearAuditDetails(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	e.oldPartition(t)
	e.auditRow(t, "older", 200)
	e.auditRow(t, "old", 91)
	e.auditRow(t, "new", 89)
	e.auditRow(t, "now", 0)
	e.auditRow(t, "only a user agent", 91)
	e.exec(t, "UPDATE auth_audit SET ip = NULL WHERE action = 'only a user agent'")
	const rest = `SELECT md5(string_agg((to_jsonb(a) - 'ip' - 'user_agent')::text, ',' ORDER BY id)) FROM auth_audit a`
	before := e.strings(t, rest)

	e.purge(t, e.ret.ClearAuditDetails, 90*day, 3)
	e.check(t, "rows with details", []string{"new", "now"}, "SELECT action FROM auth_audit WHERE ip IS NOT NULL AND user_agent IS NOT NULL")
	e.check(t, "rows with either", []string{"new", "now"}, "SELECT action FROM auth_audit WHERE ip IS NOT NULL OR user_agent IS NOT NULL")
	e.check(t, "I-11: the other columns", before, rest)
	e.purge(t, e.ret.ClearAuditDetails, 90*day, 0)

	e.auditRow(t, "old 2", 100)
	e.auditRow(t, "old 3", 101)
	if n, err := e.ret.ClearAuditDetails(t.Context(), 90*day, 1); err != nil || n != 1 {
		t.Errorf("a batch of 1 = %d, %v", n, err)
	}
	e.check(t, "after a batch of 1", []string{"new", "now", "old 2"}, "SELECT action FROM auth_audit WHERE ip IS NOT NULL")
}

// TestAuditRowsImmutable checks, as auth1_app, that no column of an audit row but ip and
// user_agent can be updated and no row deleted, on the table and on its partitions (I-11).
func TestAuditRowsImmutable(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	e.auditRow(t, "x", 0)
	columns := e.strings(t, `SELECT attname::text FROM pg_attribute WHERE attrelid = 'auth_audit'::regclass AND attnum > 0 AND NOT attisdropped`)
	partitions := e.strings(t, "SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = 'auth_audit'::regclass")
	if len(columns) < 10 || len(partitions) < 2 {
		t.Fatalf("columns %q, partitions %q", columns, partitions)
	}
	for _, table := range append(partitions, "auth_audit") {
		for _, column := range columns {
			_, err := e.app.ExecContext(t.Context(), "UPDATE "+table+" SET "+column+" = "+column)
			if allowed := column == "ip" || column == "user_agent"; allowed != (err == nil) {
				t.Errorf("UPDATE %s SET %s: %v, want allowed %v", table, column, err, allowed)
			}
		}
		for _, query := range []string{"DELETE FROM " + table, "TRUNCATE " + table} {
			if _, err := e.app.ExecContext(t.Context(), query); err == nil {
				t.Errorf("I-11: %s is allowed", query)
			}
		}
	}
}

// TestClearSessionUserAgents checks that a session loses its user agent once it has not been used
// for the horizon, whether live or ended, and one in use keeps it however old it is.
func TestClearSessionUserAgents(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	acc := e.flowAccount(t)
	for name, s := range map[string]struct {
		used         int // days ago
		idle, revoke string
	}{
		"unused":  {91, "now() + interval '1 day'", "NULL"},
		"expired": {91, "now() - interval '61 days'", "NULL"},
		"revoked": {91, "now() + interval '1 day'", "now() - interval '5 days'"},
		"in use":  {89, "now() + interval '1 day'", "NULL"},
	} {
		e.exec(t, `INSERT INTO sessions (id, account_id, client_id, amr, auth_time, user_agent, created_at, last_used_at,
				idle_expires_at, absolute_expires_at, revoked_at)
			VALUES (?, ?, 'web', '{pwd}', now(), ?, now() - interval '400 days', now() - ? * interval '1 day',
				`+s.idle+`, now() + interval '1 day', `+s.revoke+`)`, e.ids.New(), acc, name, s.used)
	}
	const rest = `SELECT md5(string_agg((to_jsonb(s) - 'user_agent')::text, ',' ORDER BY id)) FROM sessions s`
	before := e.strings(t, rest)
	e.purge(t, e.ret.ClearSessionUserAgents, 90*day, 3)
	e.check(t, "user agents", []string{"", "", "", "in use"}, "SELECT coalesce(user_agent, '') FROM sessions")
	e.check(t, "the other columns", before, rest)
}
