package app_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// successorStored reports whether the token's successor value is still stored.
func (e *refreshEnv) successorStored(t *testing.T, tok session.Secret) bool {
	t.Helper()
	var stored bool
	if err := e.su.QueryRowContext(t.Context(), "SELECT successor_enc IS NOT NULL FROM refresh_tokens WHERE token_hash = ?",
		tokenHash(tok)).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	return stored
}

// I-13: the job erases the successor of every token rotated more than the grace window ago, and
// only those.
func TestSuccessorErasureRun(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	old, recent := e.login(t, "web"), e.login(t, "web")
	for _, s := range []*app.SignedIn{old, recent} {
		if _, err := e.byCookie(t, s.Refresh, webOrigin); err != nil {
			t.Fatal(err)
		}
	}
	e.backdate(t, old.Refresh, pastGrace)
	job, err := app.NewSuccessorErasure(e.sessions, refreshGrace, slog.New(slog.NewTextHandler(e.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.successorStored(t, old.Refresh) {
		t.Error("a successor rotated past the window survived the job")
	}
	if !e.successorStored(t, recent.Refresh) {
		t.Error("the job erased a successor inside the window")
	}
}

type failingEraser struct{ err error }

func (f failingEraser) EraseSuccessors(context.Context, time.Duration) (int64, error) {
	return 0, f.err
}

func TestSuccessorErasureRunFails(t *testing.T) {
	t.Parallel()
	boom := errors.New("store down")
	job, err := app.NewSuccessorErasure(failingEraser{boom}, refreshGrace, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := job.Run(t.Context()); !errors.Is(err, boom) {
		t.Errorf("Run = %v, want the store's error", err)
	}
}

func TestNewSuccessorErasureRefuses(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	for name, build := range map[string]func() (*app.SuccessorErasure, error){
		"no store": func() (*app.SuccessorErasure, error) { return app.NewSuccessorErasure(nil, refreshGrace, log) },
		"no logger": func() (*app.SuccessorErasure, error) {
			return app.NewSuccessorErasure(failingEraser{}, refreshGrace, nil)
		},
		"grace zero": func() (*app.SuccessorErasure, error) { return app.NewSuccessorErasure(failingEraser{}, 0, log) },
		"grace over 60s": func() (*app.SuccessorErasure, error) {
			return app.NewSuccessorErasure(failingEraser{}, time.Minute+1, log)
		},
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: NewSuccessorErasure succeeded", name)
		}
	}
}
