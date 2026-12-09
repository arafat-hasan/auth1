package contract

import (
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
)

// TestEventCatalogueMatchesContract keeps app's event catalogue and api/asyncapi.yaml in step:
// every type auth1 may emit has a message at its data version, and every message is in the
// catalogue.
func TestEventCatalogueMatchesContract(t *testing.T) {
	t.Parallel()
	v := eventtest.New(t)
	inContract := map[eventtest.Message]bool{}
	for _, m := range v.Messages() {
		inContract[m] = true
		if got, ok := app.EventDataVersion(m.Name); !ok || got != m.DataVersion {
			t.Errorf("contract message %s v%d: catalogue has %d, %v", m.Name, m.DataVersion, got, ok)
		}
	}
	for _, typ := range app.EventTypes() {
		ver, _ := app.EventDataVersion(typ)
		if !inContract[eventtest.Message{Name: typ, DataVersion: ver}] {
			t.Errorf("catalogue type %s v%d has no contract message", typ, ver)
		}
	}
}
