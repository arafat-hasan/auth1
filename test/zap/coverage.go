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

// minRequests is how many requests of an operation auth1 must have served. ZAP sends about 14 to one
// without any input, and hundreds to the others; without the active scan there are one or two.
const minRequests = 10

// serverLog is what auth1's log says about the scan.
type serverLog struct {
	requests map[string]int // by "METHOD route", without those a limit refused
	faults   map[string]int // the errors auth1 logged, a request answered 5xx among them
}

// readLog reads auth1's log. ZAP's export has only the active scan's own findings, not its requests.
func readLog(file string) (serverLog, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // the script's own directory
	if err != nil {
		return serverLog{}, err
	}
	out := serverLog{requests: map[string]int{}, faults: map[string]int{}}
	for line := range bytes.Lines(raw) {
		var e struct {
			Level, Msg, Method, Route, Action, Error string
			Status                                   int
		}
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		if e.Msg == "request" && e.Status != http.StatusTooManyRequests {
			out.requests[e.Method+" "+e.Route]++
		}
		if e.Level == "ERROR" {
			out.faults[strings.Join(strings.Fields(strings.Join([]string{e.Msg, e.Method, e.Route, e.Action, e.Error}, " ")), " ")]++
		}
	}
	return out, nil
}

// coverage compares the scan with the contract, and returns what is missing. Every operation must
// have answered the contract's own request with success (2xx or 304), or with one of the answers
// that the rules accept for it: anything less may have been refused before its handler. And auth1
// must have served minRequests of it, which only the active scan sends, past the rate limits.
func coverage(imported []exchange, served map[string]int, accepted []acceptedAnswer) (missing []string) {
	succeeded, answers := map[string]bool{}, map[string][]string{}
	for _, e := range imported {
		id := operationOf(e)
		if e.status/100 == 2 || e.status == 304 || accepts(accepted, id, e) {
			succeeded[id] = true
		}
		answers[id] = append(answers[id], strings.TrimSpace(fmt.Sprint(e.status, " ", e.code)))
	}
	for _, id := range ids() {
		op := gen.Operations[id]
		switch {
		case len(answers[id]) == 0:
			missing = append(missing, fmt.Sprintf("%s (%s %s) was never sent", id, op.Method, op.Path))
		case !succeeded[id]:
			missing = append(missing, fmt.Sprintf("%s (%s %s) never succeeded: %s", id, op.Method, op.Path, strings.Join(answers[id], ", ")))
		case served[op.Method+" "+op.Path] < minRequests:
			missing = append(missing, fmt.Sprintf("%s (%s %s) was not attacked by the active scan: auth1 served %d requests of it",
				id, op.Method, op.Path, served[op.Method+" "+op.Path]))
		}
	}
	return missing
}

func accepts(accepted []acceptedAnswer, id string, e exchange) bool {
	for _, a := range accepted {
		if a.Operation == id && a.Status == e.status && a.Code == e.code {
			return true
		}
	}
	return false
}
