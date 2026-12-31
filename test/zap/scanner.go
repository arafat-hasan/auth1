package main

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
)

// ruleLine is a line of ZAP's log about one active rule, for example
// "… INFO  HostProcess - start host http://auth1:8080 | ShellShockScanRule strength MEDIUM …".
var ruleLine = regexp.MustCompile(`HostProcess - (start host|completed host/plugin) .*? \| (\S+)`)

// scannerFaults returns what ZAP's log says went wrong in ZAP itself. Its active scan ends early on an
// error of its own, and its plan succeeds all the same: only the log says so. So every rule that
// started must have completed, neither skipped nor stopped, and nothing may be logged as an error.
func scannerFaults(log []byte) []string {
	var faults, started []string
	completed := map[string]bool{}
	for line := range bytes.Lines(log) {
		line = bytes.TrimSpace(line)
		if m := ruleLine.FindSubmatch(line); m != nil {
			if rule := string(m[2]); string(m[1]) == "start host" {
				started = append(started, rule)
			} else {
				completed[rule] = true
			}
		}
		if bytes.Contains(line, []byte("] ERROR ")) {
			faults = append(faults, string(line))
		}
	}
	if len(started) == 0 {
		faults = append(faults, "no active rule started")
	}
	for _, rule := range slices.Compact(started) {
		if !completed[rule] {
			faults = append(faults, fmt.Sprintf("the active rule %s did not complete", rule))
		}
	}
	return faults
}
