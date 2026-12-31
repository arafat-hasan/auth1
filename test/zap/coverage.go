package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/arafat-hasan/auth1/internal/http/gen"
)

// exchange is a request ZAP sent and the answer to it.
type exchange struct {
	method, path string // the path without its query
	status       int
	code         string // the problem's code
}

// har is an HTTP Archive as ZAP exports it, as far as it is read.
type har struct {
	Log struct {
		Entries []struct {
			Request struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
			Response struct {
				Status  int `json:"status"`
				Content struct {
					Text     string `json:"text"`
					Encoding string `json:"encoding"`
				} `json:"content"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

// readHAR returns the exchanges of an archive with target.
func readHAR(file string) ([]exchange, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // the script's own directory
	if err != nil {
		return nil, err
	}
	var h har
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var out []exchange
	for _, e := range h.Log.Entries {
		u, err := url.Parse(e.Request.URL)
		if err != nil || u.Scheme+"://"+u.Host != target {
			continue // an attack's malformed address, which names no operation
		}
		var problem struct {
			Code string `json:"code"`
		}
		body := []byte(e.Response.Content.Text)
		if e.Response.Content.Encoding == "base64" {
			if body, err = base64.StdEncoding.DecodeString(e.Response.Content.Text); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
		}
		_ = json.Unmarshal(body, &problem) // not a problem: no code
		out = append(out, exchange{method: e.Request.Method, path: u.Path, status: e.Response.Status, code: problem.Code})
	}
	return out, nil
}

// operationOf returns the id of the contract's operation that the exchange called, "" for none.
func operationOf(e exchange) string {
	found := ""
	for id, op := range gen.Operations {
		if op.Method != e.method || !patterns[id].MatchString(e.path) {
			continue
		}
		// A path without parameters wins, as in the router.
		if found == "" || !strings.Contains(op.Path, "{") {
			found = id
		}
	}
	return found
}

var patterns = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{}
	for id, op := range gen.Operations {
		out[id] = regexp.MustCompile("^" + pathPattern(op.Path) + "$")
	}
	return out
}()

// minRequests is how many requests of an operation auth1 must have served since the accounts were
// made. ZAP sends about 14 to one without any input, and hundreds to the others; without the active
// scan there are one or two.
const minRequests = 10

// resolveRoute is the one operation that the stack calls by itself during the scan: the fake
// notification service resolves every message, always with success. What auth1 refused is ZAP's.
var resolveRoute = routeOf("resolveDeliveryReferences")

func routeOf(id string) string { return gen.Operations[id].Method + " " + gen.Operations[id].Path }

// guarded has the operations, by route, whose credential is checked before their handler, and
// whether it is a service's.
var guarded = func() map[string]bool {
	out := map[string]bool{}
	for id, op := range gen.Operations {
		if op.IsBearer() || op.Scope != "" {
			out[routeOf(id)] = op.Scope != ""
		}
	}
	return out
}()

// reached reports whether an answer shows that a request got past the limits and the credential
// checks to the operation, and that ZAP sent it.
func reached(route string, status int) bool {
	service, credential := guarded[route]
	switch {
	case status == http.StatusTooManyRequests,
		credential && status == http.StatusUnauthorized,
		service && status == http.StatusForbidden: // a bearer operation's 403 can be its handler's
		return false
	case route == resolveRoute:
		return status/100 == 4
	}
	return true
}

// serverLog is what auth1's log says about the scan.
type serverLog struct {
	requests map[string]int // by "METHOD route", those that reached the operation
	faults   map[string]int // the errors auth1 logged, a request answered 5xx among them
}

// readLog reads auth1's log. ZAP's export has only the active scan's own findings, not its requests.
func readLog(file string) (serverLog, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // the script's own directory
	if err != nil {
		return serverLog{}, err
	}
	out := serverLog{requests: map[string]int{}, faults: map[string]int{}}
	stray, strays := "", 0
	for line := range bytes.Lines(raw) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e struct {
			Level, Msg, Method, Route, Action, Error string
			Status                                   int
		}
		if json.Unmarshal(line, &e) != nil {
			// auth1 logs JSON alone: this is the Go runtime's, of a panic say, or the command's last words.
			if strays++; strays == 1 {
				stray = strings.TrimSpace(string(line))
			}
			continue
		}
		if route := e.Method + " " + e.Route; e.Msg == "request" && reached(route, e.Status) {
			out.requests[route]++
		}
		if e.Level == "ERROR" {
			out.faults[strings.Join(strings.Fields(strings.Join([]string{e.Msg, e.Method, e.Route, e.Action, e.Error}, " ")), " ")]++
		}
	}
	if strays > 0 {
		out.faults["lines that are no log record, the first: "+stray] = strays
	}
	return out, nil
}

// since returns the requests of l that before, an earlier reading of the same log, does not have.
func (l serverLog) since(before serverLog) map[string]int {
	out := map[string]int{}
	for route, n := range l.requests {
		out[route] = n - before.requests[route]
	}
	return out
}

// coverage compares the scan with the contract, and returns what is missing. Every operation must
// have answered the contract's own request with success (2xx or 304), or with one of the answers
// that the rules accept for it: anything less may have been refused before its handler. And auth1
// must have served minRequests of it, which only the active scan sends, past the rate limits and the
// credential checks. An operation listed as once is excused from that, and stale if it needs no excuse.
func coverage(imported []exchange, served map[string]int, r rules) (missing, stale []string) {
	succeeded, answers := map[string]bool{}, map[string][]string{}
	for _, e := range imported {
		id := operationOf(e)
		if e.status/100 == 2 || e.status == 304 || accepts(r.Accept, id, e) {
			succeeded[id] = true
		}
		answers[id] = append(answers[id], strings.TrimSpace(fmt.Sprint(e.status, " ", e.code)))
	}
	for _, id := range ids() {
		op := gen.Operations[id]
		once := slices.ContainsFunc(r.Once, func(o onceOperation) bool { return o.Operation == id })
		attacked := served[routeOf(id)] >= minRequests
		if once && attacked {
			stale = append(stale, fmt.Sprintf("%s is listed as reached once, and was attacked", id))
		}
		switch {
		case len(answers[id]) == 0:
			missing = append(missing, fmt.Sprintf("%s (%s %s) was never sent", id, op.Method, op.Path))
		case !succeeded[id]:
			missing = append(missing, fmt.Sprintf("%s (%s %s) never succeeded: %s", id, op.Method, op.Path, strings.Join(answers[id], ", ")))
		case !attacked && !once:
			missing = append(missing, fmt.Sprintf("%s (%s %s) was not attacked by the active scan: %d requests reached it",
				id, op.Method, op.Path, served[routeOf(id)]))
		}
	}
	return missing, stale
}

func accepts(accepted []acceptedAnswer, id string, e exchange) bool {
	for _, a := range accepted {
		if a.Operation == id && a.Status == e.status && a.Code == e.code {
			return true
		}
	}
	return false
}
