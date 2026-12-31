package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/http/gen"
)

// rules is rules.yaml: what the scan may find and still pass, each with its reason.
type rules struct {
	Ignore []ignoredAlert   `yaml:"ignore"`
	Accept []acceptedAnswer `yaml:"accept"`
	Once   []onceOperation  `yaml:"once"`
}

// ignoredAlert is a ZAP rule whose alerts do not fail the scan on the operations named, or on every
// URL with "all: true".
type ignoredAlert struct {
	Plugin     int      `yaml:"plugin"`
	Variant    string   `yaml:"variant"`     // ZAP's alertRef, to ignore one check of the rule alone
	NoEvidence bool     `yaml:"no_evidence"` // only alerts that quote nothing of the answer
	Name       string   `yaml:"name"`
	Operations []string `yaml:"operations"`
	All        bool     `yaml:"all"`
	Reason     string   `yaml:"reason"`
}

// acceptedAnswer is an answer other than a success that proves an operation was reached.
type acceptedAnswer struct {
	Operation string `yaml:"operation"`
	Status    int    `yaml:"status"`
	Code      string `yaml:"code"`
	Reason    string `yaml:"reason"`
}

// onceOperation is an operation that the active scan cannot reach: its first success uses up the
// credential that every later request sends.
type onceOperation struct {
	Operation string `yaml:"operation"`
	Reason    string `yaml:"reason"`
}

// minReason is the shortest reason that can say something.
const minReason = 30

// parseRules reads rules.yaml strictly.
func parseRules(raw []byte) (rules, error) {
	var r rules
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil && !errors.Is(err, io.EOF) {
		return rules{}, err
	}
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	known := func(what, id string) {
		if _, ok := gen.Operations[id]; !ok {
			bad("%s: the contract has no operation %q", what, id)
		}
	}
	seen := map[int]bool{}
	for _, i := range r.Ignore {
		what := fmt.Sprintf("ignored rule %d", i.Plugin)
		if i.Plugin <= 0 || i.Name == "" {
			bad("%s: want ZAP's rule id and its name", what)
		}
		if seen[i.Plugin] {
			bad("%s: listed twice", what)
		}
		seen[i.Plugin] = true
		if len(strings.TrimSpace(i.Reason)) < minReason {
			bad("%s: want a reason", what)
		}
		if i.Variant != "" && !i.NoEvidence {
			// The report has one alertRef for all the alerts of a name, the first one's.
			bad("%s: a variant needs no_evidence: true, or it can hide the rule's other checks", what)
		}
		if i.All == (len(i.Operations) > 0) {
			bad("%s: want either its operations or all: true", what)
		}
		for _, id := range i.Operations {
			known(what, id)
		}
	}
	for _, a := range r.Accept {
		what := "accepted answer of " + a.Operation
		known(what, a.Operation)
		if a.Status < 400 || a.Status >= 500 || slices.Contains([]int{401, 404, 429}, a.Status) || a.Code == "" || a.Code == "CALLER_NOT_ALLOWED" {
			bad("%s: %d %q may be given before the handler", what, a.Status, a.Code)
		}
		if len(strings.TrimSpace(a.Reason)) < minReason {
			bad("%s: want a reason", what)
		}
	}
	for _, o := range r.Once {
		what := "once " + o.Operation
		known(what, o.Operation)
		if len(strings.TrimSpace(o.Reason)) < minReason {
			bad("%s: want a reason", what)
		}
	}
	return r, errors.Join(errs...)
}

// alert is one instance of a ZAP finding.
type alert struct {
	plugin      int
	variant     string
	name, risk  string
	method, url string
	evidence    string
}

// report is ZAP's traditional-json report, as far as it is read.
type report struct {
	Site []struct {
		Alerts []struct {
			PluginID  string `json:"pluginid"`
			AlertRef  string `json:"alertRef"`
			Name      string `json:"name"`
			RiskCode  string `json:"riskcode"`
			RiskDesc  string `json:"riskdesc"`
			Instances []struct {
				URI      string `json:"uri"`
				Method   string `json:"method"`
				Evidence string `json:"evidence"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

// parseReport returns the alerts of Low risk and above.
func parseReport(raw []byte) ([]alert, error) {
	var r report
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("ZAP's report: %w", err)
	}
	if len(r.Site) == 0 {
		return nil, errors.New("ZAP's report names no site: nothing was scanned")
	}
	var out []alert
	for _, site := range r.Site {
		for _, a := range site.Alerts {
			plugin, err := strconv.Atoi(a.PluginID)
			if err != nil {
				return nil, fmt.Errorf("ZAP's report: rule id %q", a.PluginID)
			}
			risk, err := strconv.Atoi(a.RiskCode)
			if err != nil {
				return nil, fmt.Errorf("ZAP's report: risk %q of rule %d", a.RiskCode, plugin)
			}
			if risk == 0 {
				continue // informational
			}
			if len(a.Instances) == 0 {
				return nil, fmt.Errorf("ZAP's report: rule %d (%s) raised an alert without an instance", plugin, a.Name)
			}
			for _, i := range a.Instances {
				out = append(out, alert{plugin: plugin, variant: a.AlertRef, name: a.Name, risk: a.RiskDesc, method: i.Method, url: i.URI, evidence: i.Evidence})
			}
		}
	}
	return out, nil
}

// judge returns the alerts that no rule ignores, and the ignored rules and operations that matched
// nothing: they hide the next finding for no reason.
func judge(alerts []alert, ignored []ignoredAlert) (found []alert, stale []string) {
	all, byOperation := map[int]bool{}, map[string]bool{}
	key := func(plugin int, id string) string { return strconv.Itoa(plugin) + " " + id }
	for _, a := range alerts {
		id := ""
		if u, err := url.Parse(a.url); err == nil {
			id = operationOf(exchange{method: a.method, path: u.Path})
		}
		n := slices.IndexFunc(ignored, func(i ignoredAlert) bool {
			return i.Plugin == a.plugin && (i.Variant == "" || i.Variant == a.variant) &&
				(!i.NoEvidence || a.evidence == "") && (i.All || slices.Contains(i.Operations, id))
		})
		if n < 0 {
			found = append(found, a)
			continue
		}
		all[a.plugin], byOperation[key(a.plugin, id)] = true, true
	}
	for _, i := range ignored {
		if i.All && !all[i.Plugin] {
			stale = append(stale, fmt.Sprintf("rule %d (%s) raised nothing", i.Plugin, i.Name))
		}
		for _, id := range i.Operations {
			if !byOperation[key(i.Plugin, id)] {
				stale = append(stale, fmt.Sprintf("rule %d (%s) raised nothing on %s", i.Plugin, i.Name, id))
			}
		}
	}
	return found, stale
}

// check judges the scan whose files are in work, and prints what it judged.
func check(work, rulesFile string) error {
	raw, err := os.ReadFile(rulesFile) //nolint:gosec // the caller's
	if err != nil {
		return err
	}
	r, err := parseRules(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", rulesFile, err)
	}
	imported, err := readHAR(filepath.Join(work, importedFile))
	if err != nil {
		return err
	}
	served, err := readLog(filepath.Join(work, logFile))
	if err != nil {
		return err
	}
	seeded, err := readLog(filepath.Join(work, seededFile))
	if err != nil {
		return err
	}
	if raw, err = os.ReadFile(filepath.Join(work, zapLogFile)); err != nil { //nolint:gosec // the script's own directory
		return err
	}
	broken := scannerFaults(raw)
	if raw, err = os.ReadFile(filepath.Join(work, reportFile)); err != nil { //nolint:gosec // as above
		return err
	}
	alerts, err := parseReport(raw)
	if err != nil {
		return err
	}
	requests := served.since(seeded)
	missing, attacked := coverage(imported, requests, r)
	found, stale := judge(alerts, r.Ignore)
	stale = append(stale, attacked...)
	total := 0
	for _, n := range requests {
		total += n
	}
	fmt.Printf("operations: %d of %d covered, %d of them reached once and not attacked; %d requests reached one\n",
		len(gen.Operations)-len(missing), len(gen.Operations), len(r.Once), total)
	fmt.Printf("alerts: %d from Low upwards, %d of them not ignored\n", len(alerts), len(found))
	for _, m := range missing {
		fmt.Println("NOT COVERED:", m)
	}
	for _, a := range found {
		fmt.Printf("ALERT: %s, rule %d (%s) %s: %s %s %q\n", a.risk, a.plugin, a.variant, a.name, a.method, a.url, a.evidence)
	}
	for _, s := range stale {
		fmt.Println("STALE:", s)
	}
	for _, f := range slices.Sorted(maps.Keys(served.faults)) {
		fmt.Printf("FAULT: auth1 logged %d times: %s\n", served.faults[f], f)
	}
	for _, b := range broken {
		fmt.Println("SCANNER:", b)
	}
	if len(missing)+len(found)+len(stale)+len(served.faults)+len(broken) > 0 {
		return errors.New("the scan failed")
	}
	return nil
}
