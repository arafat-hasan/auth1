package main

import (
	"strings"
	"testing"
	"time"
)

// TestSuccessorErasureJob checks T-14's last clause through serve and its scheduler: no
// successor rotated more than tokens.refresh_reuse_grace ago survives the successor-erasure job
// (I-13), one inside the window does, and the job records auth1_job_last_success_timestamp.
func TestSuccessorErasureJob(t *testing.T) {
	s := startRegServerWith(t, []func(*serveDeps){fastJobs})
	// An account, a session and two rotated tokens, written directly: the job reads no value.
	if _, err := s.db.ExecContext(t.Context(), `
		WITH a AS (
			INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, created_at, updated_at)
			VALUES ('019b0000-0000-7000-8000-000000000001', 'active', now(), '\x00'::bytea, 'en', 'web', now(), now()) RETURNING id),
		s AS (
			INSERT INTO sessions (id, account_id, client_id, amr, auth_time, created_at, last_used_at, idle_expires_at, absolute_expires_at)
			SELECT '019b0000-0000-7000-8000-000000000002', id, 'web', '{pwd}', now(), now(), now(), now() + interval '1 day', now() + interval '1 day' FROM a RETURNING id)
		INSERT INTO refresh_tokens (token_hash, session_id, issued_at, rotated_at, successor_hash, successor_enc)
		SELECT '\x01'::bytea, id, now(), now() - interval '11 seconds', '\x02'::bytea, '\x99'::bytea FROM s
		UNION ALL SELECT '\x02'::bytea, id, now(), now() - interval '1 second', '\x03'::bytea, '\x99'::bytea FROM s
		UNION ALL SELECT '\x03'::bytea, id, now(), NULL, NULL, NULL FROM s`); err != nil {
		t.Fatal(err)
	}
	stored := func(hash string) bool {
		var ok bool
		if err := s.db.QueryRowContext(t.Context(), "SELECT successor_enc IS NOT NULL FROM refresh_tokens WHERE token_hash = $1::bytea", hash).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	deadline := time.Now().Add(10 * time.Second)
	for stored(`\x01`) {
		if time.Now().After(deadline) {
			t.Fatal("I-13: a successor rotated 11 s ago (grace 10 s) survived; the job did not run")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !stored(`\x02`) {
		t.Error("the job erased a successor rotated inside the window")
	}
	_, body := get(t, s.metrics+"/metrics")
	if !strings.Contains(body, `auth1_job_last_success_timestamp{job_name="successor-erasure"`) {
		t.Error("no auth1_job_last_success_timestamp for successor-erasure")
	}
}
