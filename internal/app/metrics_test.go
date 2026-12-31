package app_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// counts is what was counted of one metric, by its labels: {"web grace": 1} of "refresh".
type counts map[string]int

// wantCounted checks what m counted of metric since the last call. It forgets the other metrics
// too, so check one metric for each thing done.
func wantCounted(t *testing.T, m *fakes.Metrics, what, metric string, want counts) {
	t.Helper()
	got := counts{}
	for k, n := range maps.All(m.Take()) {
		if labels, ok := strings.CutPrefix(k, metric+" "); ok {
			got[labels] = n
		}
	}
	if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("%s: %s counted (-want +got):\n%s", what, metric, diff)
	}
}
