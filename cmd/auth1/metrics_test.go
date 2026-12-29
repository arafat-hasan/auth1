package main

import (
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/telemetry"
	"github.com/arafat-hasan/auth1/internal/testing/assertiontest"
	"github.com/arafat-hasan/auth1/internal/testing/redistest"
)

// exposed are the catalogue names that Prometheus sees under another name.
var exposed = map[string]string{"http.server.request.duration": "http_server_request_duration_seconds"}

// scopeLabels are the labels the exporter puts on every series.
var scopeLabels = regexp.MustCompile(`otel_scope_[a-z_]+="[^"]*",?`)

// series are the samples of a scrape by name and labels, without the exporter's scope labels.
type series map[string]float64

// scrapeSeries scrapes /metrics.
func (s regServer) scrapeSeries(t *testing.T) series {
	t.Helper()
	status, body := get(t, s.metrics+"/metrics")
	if status != http.StatusOK {
		t.Fatalf("GET /metrics = %d", status)
	}
	out := series{}
	for line := range strings.Lines(body) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		v, err := strconv.ParseFloat(line[i+1:], 64)
		if err != nil {
			t.Fatalf("sample %q: %v", line, err)
		}
		key := strings.Replace(scopeLabels.ReplaceAllString(line[:i], ""), ",}", "}", 1)
		out[strings.TrimSuffix(key, "{}")] = v
	}
	return out
}

// missing returns the catalogue's metrics that have no series in s, sorted.
func (s series) missing() []string {
	var out []string
	for _, name := range telemetry.InstrumentNames() {
		if n, ok := exposed[name]; ok {
			name = n
		}
		found := false
		for key := range s {
			base, _, _ := strings.Cut(key, "{")
			found = found || base == name || base == name+"_count"
		}
		if !found {
			out = append(out, name)
		}
	}
	return out
}

// counters are the auth1 counters of s.
func (s series) counters() series {
	out := series{}
	for key, v := range s {
		if base, _, _ := strings.Cut(key, "{"); strings.HasPrefix(base, "auth1_") && strings.HasSuffix(base, "_total") {
			out[key] = v
		}
	}
	return out
}

// TestMetricsComplete (WP-83, TDD-08 §5.2): a fresh start exposes every metric but the histograms,
// each counter with all its series at 0, so that the first increment is an increase; traffic then
// moves them, makes no series that was not there (G-6: the label values are a closed set) and fills
// the histograms. So every metric of the catalogue has a recorder.
func TestMetricsComplete(t *testing.T) {
	c := assertiontest.NewClient(t, "reports", "ES256")
	keys := filepath.Join(t.TempDir(), "reports.jwks.json")
	if err := os.WriteFile(keys, c.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	edit := func(t *testing.T, cfg string) string {
		t.Helper()
		const line = "  callers:\n"
		out := withClientCredentials(keys)(t, cfg)
		if !strings.Contains(out, line) {
			t.Fatalf("no %q; update the test", line)
		}
		return strings.Replace(out, line, line+
			"    - identity: "+introGateway+"\n      scopes: [tokens:introspect]\n"+
			"    - identity: "+introNotifier+"\n      scopes: [delivery:resolve]\n", 1)
	}
	rds := redistest.NewServer(t)
	reg := startRegServerFull(t, edit, nil, "AUTH1_REDIS_ADDRESS="+rds.Addr(),
		"AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100", "AUTH1_RATE_LIMITS_SIGN_IN_IP_LIMIT=1000",
		"AUTH1_RATE_LIMITS_SEND_IP_LIMIT=100", "AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=100", "AUTH1_RATE_LIMITS_RESET_IP_LIMIT=1")
	waitReady(t, reg.api, http.StatusOK, "ok", 10*time.Second)
	s := ccServer{signInServer: signInServer{regServer: reg, redis: rds}, client: c}

	// The workers record their gauges as they start.
	histograms := []string{"auth1_hash_duration_seconds", "auth1_hash_queue_seconds"}
	var fresh series
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		fresh = s.scrapeSeries(t)
		left := slices.DeleteFunc(fresh.missing(), func(n string) bool {
			return slices.Contains(histograms, n) || n == exposed["http.server.request.duration"]
		})
		left = append(left, unselected(t, fresh)...) // each job ends its first run in its own time
		if len(left) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a fresh start lacks: %s", strings.Join(left, "; "))
		}
	}
	for key, v := range fresh.counters() {
		if v != 0 {
			t.Errorf("a fresh start has %s = %v; want 0", key, v)
		}
	}
	for _, key := range []string{
		`auth1_signing_key_problem{problem="file_invalid"}`, `auth1_signing_key_problem{problem="not_promotable"}`,
		`auth1_expired_flow_age_seconds`,
	} {
		if v, ok := fresh[key]; !ok || v != 0 {
			t.Errorf("a fresh start has %s = %v, %v; want 0", key, v, ok)
		}
	}
	if left, limit := fresh["auth1_sms_budget_remaining"], fresh["auth1_sms_budget_limit"]; left != 100 || limit != 100 {
		t.Errorf("SMS budget %v of %v; want 100 of 100", left, limit)
	}

	id, token, cookie := s.webSignIn(t, "ada@example.org")
	s.signIn(t, "web", "ada@example.org", "not the password", "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
	s.refresh(t, refreshReq{cookie: cookie, origin: webOrigin}).want(t, http.StatusOK, "")
	s.introspectAs(t, introGateway, token).want(t, http.StatusOK, "")
	s.introspectAs(t, "Bearer "+s.serviceToken(t), "nonsense").wantInactive(t, "nonsense")
	s.introspectAs(t, introNotifier, token).want(t, http.StatusForbidden, "CALLER_NOT_ALLOWED")
	s.introspectAs(t, "spiffe://cluster.local/ns/test/sa/stranger", token).want(t, http.StatusForbidden, "CALLER_NOT_ALLOWED")
	s.register(t, `{"email":"bob@example.org","phone":"`+regPhone+`"}`)
	sms := s.sentOf(t, s.messages(t, regPhone, 1)[0])
	s.hook(t, introNotifier, resolveJSON(sms.requestID, sms.typ, sms.vars["code"])).want(t, http.StatusOK, "")
	s.confirmTOTP(t, id)
	s.recoveryCodes(t, id, "ABCDE-FGHJK")
	handle := s.mfaHandle(t, "ada@example.org")
	s.complete(t, handle, `{"totp":"`+wrongTOTP()+`"}`).want(t, http.StatusBadRequest, "CODE_INVALID")
	s.complete(t, handle, `{"totp":"`+totpCode(0)+`"}`).want(t, http.StatusOK, "")
	s.requestReset(t, "ada@example.org")
	s.requestReset(t, "ada@example.org") // past L-5, which answers 202 all the same
	rds.Stop(t)
	s.signIn(t, "web", "nobody@example.org", regPassword, "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")

	got := s.scrapeSeries(t)
	if left := got.missing(); len(left) != 0 {
		t.Errorf("after traffic, no %v", left)
	}
	for key := range got.counters() {
		if _, ok := fresh[key]; !ok {
			t.Errorf("traffic made the series %s; want every series there at 0 from the start", key)
		}
	}
	for _, key := range []string{
		`auth1_sign_ins_total{client="web",result="ok",step="first_factor"}`,
		`auth1_sign_ins_total{client="web",result="invalid",step="first_factor"}`,
		`auth1_sign_ins_total{client="web",result="mfa_required",step="first_factor"}`,
		`auth1_sign_ins_total{client="web",result="ok",step="second_factor"}`,
		`auth1_refresh_total{client="web",result="ok"}`,
		`auth1_registrations_total{client="web",stage="started"}`,
		`auth1_registrations_total{client="web",stage="completed"}`,
		`auth1_challenges_total{purpose="verify_identifier",result="sent"}`,
		`auth1_challenges_total{purpose="verify_identifier",result="verified"}`,
		`auth1_second_factor_total{kind="totp",result="ok"}`,
		`auth1_second_factor_total{kind="totp",result="invalid"}`,
		`auth1_resolver_requests_total{result="ok"}`,
		`auth1_introspections_total{active="true",caller="` + introGateway + `"}`,
		`auth1_introspections_total{active="false",caller="reports"}`,
		`auth1_service_calls_denied_total{caller="` + introNotifier + `",scope="tokens:introspect"}`,
		`auth1_service_calls_denied_total{caller="unknown",scope="tokens:introspect"}`,
		`auth1_rate_limited_total{rule="reset_ip"}`,
		`auth1_rate_limiter_errors_total`,
		`auth1_sms_sent_total`,
		`auth1_hash_duration_seconds_count`,
		`auth1_hash_queue_seconds_count`,
	} {
		if got[key] <= 0 {
			t.Errorf("%s = %v after traffic; want more than 0. Like it: %v", key, got[key], got.like(key))
		}
	}
	for _, le := range []string{"0.2", "0.3", "0.5"} { // the SLIs' thresholds
		found := false
		for key := range got {
			found = found || strings.HasPrefix(key, "http_server_request_duration_seconds_bucket{") && strings.Contains(key, `le="`+le+`"`)
		}
		if !found {
			t.Errorf("http.server.request.duration has no bucket le=%q", le)
		}
	}
}

// like returns the series of key's metric, sorted.
func (s series) like(key string) []string {
	base, _, _ := strings.Cut(key, "{")
	return slices.DeleteFunc(slices.Sorted(maps.Keys(s)), func(k string) bool {
		return k != base && !strings.HasPrefix(k, base+"{")
	})
}

// unselected compares the alert rules with the series of a fresh start: it returns the label values
// they select that nothing exposes, and the jobs that serve runs and they do not watch.
func unselected(t *testing.T, fresh series) []string {
	t.Helper()
	rules, err := os.ReadFile("deploy/prometheus/alerts.rules.yaml") // serve runs in the repository's root
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	watched := map[string]bool{}
	for _, m := range regexp.MustCompile(`(auth1_[a-z_]+)\{([a-z_]+)=~?"([^"]+)"\}`).FindAllStringSubmatch(string(rules), -1) {
		for _, value := range strings.Split(m[3], "|") {
			label := m[2] + `="` + value + `"`
			if m[2] == "job_name" {
				watched[m[1]+"{"+label+"}"] = true
			}
			if value == "event" {
				continue // the relay of events is off without a broker
			}
			if !slices.ContainsFunc(fresh.like(m[1]), func(k string) bool { return strings.Contains(k, label) }) {
				out = append(out, "the selected "+m[1]+"{"+label+"}")
			}
		}
	}
	for _, job := range fresh.like("auth1_job_last_success_timestamp") {
		if !watched[job] {
			out = append(out, "an alert on "+job)
		}
	}
	return out
}
