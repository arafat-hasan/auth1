package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
	"github.com/arafat-hasan/auth1/internal/testing/rabbitmqtest"
)

// brokerEnv writes url to a file and returns the overrides that make serve publish to exchange.
func brokerEnv(t *testing.T, url, exchange string) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "amqp-url")
	writeFile(t, path, url)
	return []string{"AUTH1_AMQP_URL_FILE=" + path, "AUTH1_EVENTS_EXCHANGE=" + exchange}
}

// waitCheck polls /readyz until the named check is in state, and returns the status code.
func waitCheck(t *testing.T, api, name, state string, within time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		code, body := get(t, api+"/readyz")
		if check(t, body, name) == state {
			return code
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz = %d %s after %v; want %s %s", code, body, within, name, state)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestServePublishesEvents registers through the API and verifies the phone: the verification's
// account.identifier_verified reaches the broker as a CloudEvent that validates against the
// contract, and /readyz reports the broker.
func TestServePublishesEvents(t *testing.T) {
	url, ex := rabbitmqtest.URL(t), rabbitmqtest.Exchange(t)
	got := rabbitmqtest.Consume(t, url, ex)
	s := startRegServer(t, brokerEnv(t, url, ex)...)
	if code := waitCheck(t, s.api, "broker", "ok", 30*time.Second); code != http.StatusOK {
		t.Errorf("/readyz = %d", code)
	}

	flowID, handle := s.register(t, `{"email":"ada@example.org","phone":"+44 7400 123456"}`)
	code := variable(t, s.messages(t, regPhone, 1)[0], "code")
	s.verify(t, flowID, handle, code).want(t, http.StatusOK, "")

	select {
	case d := <-got:
		eventtest.New(t).Check(t, d.Body)
		var ev struct {
			Type string `json:"type"`
			Data struct {
				IdentifierType string `json:"identifier_type"`
			} `json:"data"`
		}
		if err := json.Unmarshal(d.Body, &ev); err != nil {
			t.Fatal(err)
		}
		if d.RoutingKey != app.EventIdentifierVerified || ev.Type != app.EventIdentifierVerified || ev.Data.IdentifierType != "phone" {
			t.Errorf("event %s: %s", d.RoutingKey, d.Body)
		}
		if bytes.Contains(d.Body, []byte("7400")) {
			t.Errorf("the event holds the phone number: %s", d.Body)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no event reached the broker")
	}
}

// TestServeBrokerDownStaysReady checks SDD D-19: the broker is reported in /readyz but never
// fails it; events wait in the outbox.
func TestServeBrokerDownStaysReady(t *testing.T) {
	b := rabbitmqtest.NewServer(t)
	s := startRegServer(t, brokerEnv(t, b.URL(), rabbitmqtest.Exchange(t))...)
	waitCheck(t, s.api, "broker", "ok", 30*time.Second)
	b.Stop(t)
	if code := waitCheck(t, s.api, "broker", "failing", 30*time.Second); code != http.StatusOK {
		t.Errorf("/readyz with the broker down = %d, want 200", code)
	}
}

// TestServeNoAMQPURL checks the development fallback: with an empty amqp.url_file serve runs
// without the event relay, and /readyz has no broker check.
func TestServeNoAMQPURL(t *testing.T) {
	s := startRegServer(t) // the example's url file is empty
	waitReady(t, s.api, http.StatusOK, "ok", 30*time.Second)
	if _, body := get(t, s.api+"/readyz"); check(t, body, "broker") != "" {
		t.Errorf("/readyz lists a broker: %s", body)
	}
}

// TestLoadPublisher checks the amqp.url_file rule (TDD-08 §3.1): outside development an empty
// file or a URL that is not amqps is refused, without the URL in the error; in development an
// empty file turns the relay off.
func TestLoadPublisher(t *testing.T) {
	t.Parallel()
	const password = "pw-s3cret"
	logger := slog.New(slog.DiscardHandler)
	file := func(url string) config.SecretFile {
		path := filepath.Join(t.TempDir(), "url")
		writeFile(t, path, url)
		return config.NewSecretFile(path)
	}
	tests := []struct {
		name      string
		env       config.Environment
		url       string
		wantNil   bool // no publisher, no error
		wantError bool
	}{
		{"empty in development", config.EnvDevelopment, "", true, false},
		{"empty in production", config.EnvProduction, "", false, true},
		{"amqp in production", config.EnvProduction, "amqp://auth1:" + password + "@broker:5672/", false, true},
		{"amqps in production", config.EnvProduction, "amqps://auth1:" + password + "@broker:5671/", false, false},
		{"amqp in development", config.EnvDevelopment, "amqp://auth1:" + password + "@localhost:5672/", false, false},
	}
	for _, tc := range tests {
		cfg := config.Default()
		cfg.App.Environment = tc.env
		cfg.AMQP.URLFile = file(tc.url)
		p, err := loadPublisher(&cfg, logger)
		switch {
		case tc.wantError && err == nil:
			t.Errorf("%s: accepted", tc.name)
		case !tc.wantError && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.wantNil && p != nil:
			t.Errorf("%s: a publisher", tc.name)
		case !tc.wantNil && !tc.wantError && p == nil:
			t.Errorf("%s: no publisher", tc.name)
		}
		if err != nil && strings.Contains(err.Error(), password) {
			t.Errorf("%s: the error shows the password: %v", tc.name, err)
		}
		if tc.name == "empty in production" && !errors.Is(err, amqp.ErrNoURL) {
			t.Errorf("%s: %v, want ErrNoURL", tc.name, err)
		}
	}
}

// TestServeRefusesAMQPURL checks that serve refuses a plain amqp URL outside development before
// it opens anything, and does not print the URL.
func TestServeRefusesAMQPURL(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	restoreDefaults(t)
	path := filepath.Join(t.TempDir(), "url")
	writeFile(t, path, "amqp://auth1:pw-s3cret@broker:5672/")
	var out bytes.Buffer
	run := newTestServeCmd(testDeps(make(chan [2]string, 2)), &out,
		[]string{"AUTH1_AMQP_URL_FILE=" + path}, "--config", "config.example.yaml")
	err := run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "amqps") {
		t.Fatalf("serve = %v, want the amqps refusal", err)
	}
	if strings.Contains(err.Error()+out.String(), "pw-s3cret") {
		t.Errorf("serve showed the URL: %v\n%s", err, out.String())
	}
}
