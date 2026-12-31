package deploy

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/telemetry"
)

// rulesDir holds the Prometheus rules; scripts/check-alerts.sh runs their tests with promtool.
const rulesDir = "../../deploy/prometheus"

// rule is a recording or an alerting rule.
type rule struct {
	Record, Alert, Expr string
	Labels, Annotations map[string]string
}

// readYAML decodes the file at path into v.
func readYAML(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // the repository's rules
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// rules returns the rules of file.
func rules(t *testing.T, file string) []rule {
	t.Helper()
	var f struct{ Groups []struct{ Rules []rule } }
	readYAML(t, filepath.Join(rulesDir, file), &f)
	var out []rule
	for _, g := range f.Groups {
		out = append(out, g.Rules...)
	}
	if len(out) == 0 {
		t.Fatalf("no rules in %s", file)
	}
	return out
}

// section returns the part of TDD-08 from heading to the next of its kind.
func section(t *testing.T, heading string) string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/tdd/TDD-08-operations-and-quality.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(raw), "\n"+heading)
	if !ok {
		t.Fatalf("TDD-08 has no %q", heading)
	}
	level, _, _ := strings.Cut(heading, " ")
	body, _, _ := strings.Cut(after, "\n"+level+" ")
	return body
}

// names returns the distinct first groups of re in s, sorted.
func names(re, s string) []string {
	set := map[string]bool{}
	for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(s, -1) {
		set[m[1]] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// TestAlertsMatchDesign: the alerts are those of TDD-08 §5.4, each with a severity and the runbook
// that §5.4 gives it, by the file name in §6.
func TestAlertsMatchDesign(t *testing.T) {
	t.Parallel()
	files := map[string]string{} // by the runbook's number in §6
	for _, m := range regexp.MustCompile("(?m)^([0-9]+)\\. \\*\\*.*?\\(`([a-z-]+\\.md)`\\)").FindAllStringSubmatch(section(t, "## 6. "), -1) {
		files[m[1]] = m[2]
	}
	want := map[string]string{} // the runbook by alert
	for _, m := range regexp.MustCompile(`(?m)^\|.*\| §6\.([0-9]+) \|$`).FindAllStringSubmatch(section(t, "### 5.4 "), -1) {
		for _, alert := range names("`(Auth1[A-Za-z]+)`", m[0]) {
			want[alert] = "docs/runbooks/" + files[m[1]]
		}
	}
	got := map[string]string{}
	for _, r := range rules(t, "alerts.rules.yaml") {
		if old, ok := got[r.Alert]; ok && old != r.Annotations["runbook"] {
			t.Errorf("%s has the runbooks %s and %s", r.Alert, old, r.Annotations["runbook"])
		}
		got[r.Alert] = r.Annotations["runbook"]
		if s := r.Labels["severity"]; s != "critical" && s != "warning" {
			t.Errorf("%s has severity %q", r.Alert, s)
		}
		if r.Annotations["summary"] == "" {
			t.Errorf("%s has no summary", r.Alert)
		}
	}
	if len(want) == 0 || !maps.Equal(got, want) {
		t.Errorf("alerts and runbooks:\n%v\nTDD-08 has\n%v", got, want)
	}
}

// TestAlertsTested: each alert has a promtool case in which it fires and one in which it does not.
func TestAlertsTested(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join(rulesDir, "tests", "*.test.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	fires, silent := map[string]bool{}, map[string]bool{}
	for _, f := range files {
		var doc struct {
			Tests []struct {
				Cases []struct {
					Alertname string
					Expected  []any `yaml:"exp_alerts"`
				} `yaml:"alert_rule_test"`
			}
		}
		readYAML(t, f, &doc)
		for _, test := range doc.Tests {
			for _, c := range test.Cases {
				if len(c.Expected) > 0 {
					fires[c.Alertname] = true
				} else if !strings.HasSuffix(f, "fresh_start.test.yaml") { // which is silent for every alert
					silent[c.Alertname] = true
				}
			}
		}
	}
	for _, r := range rules(t, "alerts.rules.yaml") {
		if !fires[r.Alert] || !silent[r.Alert] {
			t.Errorf("%s: a firing case %v, a silent one %v; want both", r.Alert, fires[r.Alert], silent[r.Alert])
		}
	}
}

// TestRulesUseKnownMetrics: the rules name only metrics of the catalogue and series they record.
func TestRulesUseKnownMetrics(t *testing.T) {
	t.Parallel()
	known := append(telemetry.InstrumentNames(),
		"http_server_request_duration_seconds_count", "http_server_request_duration_seconds_bucket")
	all := append(rules(t, "recording.rules.yaml"), rules(t, "alerts.rules.yaml")...)
	for _, r := range all {
		if r.Record != "" {
			known = append(known, r.Record)
		}
	}
	for _, r := range all {
		used := names(`\b((?:auth1[_:]|http_server_)[a-z0-9_:]+)`, regexp.MustCompile(`"[^"]*"`).ReplaceAllString(r.Expr, `""`))
		if len(used) == 0 {
			t.Errorf("%s%s uses no metric", r.Record, r.Alert)
		}
		for _, m := range used {
			if !slices.Contains(known, m) {
				t.Errorf("%s%s uses %s, which nothing exposes", r.Record, r.Alert, m)
			}
		}
	}
}

// TestJobAlertsCoverPeriodicJobs: both job alerts name every periodic job, and never bootstrap,
// which runs once. TestMetricsComplete in cmd/auth1 holds the list to the jobs that serve runs.
func TestJobAlertsCoverPeriodicJobs(t *testing.T) {
	t.Parallel()
	want := []string{app.FlowExpiryJob, app.SuccessorErasureJob, app.PurgeJob, app.DetailClearingJob, app.AuditPartitionsJob}
	slices.Sort(want)
	got := map[string][]string{}
	for _, r := range rules(t, "alerts.rules.yaml") {
		for _, sel := range names(`job_name=~?"([^"]+)"`, r.Expr) {
			got[r.Alert] = append(got[r.Alert], strings.Split(sel, "|")...)
		}
	}
	for _, alert := range []string{"Auth1JobStalled", "Auth1JobNeverSucceeded"} {
		if slices.Sort(got[alert]); !slices.Equal(got[alert], want) {
			t.Errorf("%s watches %v; want %v", alert, got[alert], want)
		}
	}
}
