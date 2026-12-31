package postgres

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// TestReencryptPlans checks that each page of a re-encryption comes from the table's primary key, in
// its order (TDD-01 §3.1). A page that has to be sorted reads the whole table, once for each page.
// With scans and sorts discouraged, the planner sorts only when no index gives the order.
func TestReencryptPlans(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(path, []byte(pgtest.DSN(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := Open(config.Database{DSNFile: config.NewSecretFile(path), MaxConns: 1, AcquireTimeout: 5 * time.Second}, config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(t.Context(), "SET LOCAL enable_seqscan = off; SET LOCAL enable_sort = off"); err != nil {
		t.Fatal(err)
	}
	past := map[string][]string{"refresh_tokens": {"00ff"}, "idempotency_keys": {"mesh:orders", "key"}}
	for _, c := range sealedColumns {
		after, ok := past[c.table]
		if !ok {
			after = []string{"00000000-0000-7000-8000-000000000001"}
		}
		for page, from := range map[string][]string{"first": nil, "next": after} {
			q, params := c.pageQuery([]byte{1, 0, 2}, from, 200)
			var lines []string
			if err := tx.NewRaw("EXPLAIN "+q, params...).Scan(t.Context(), &lines); err != nil {
				t.Fatalf("%s: %v in %s", c.name(), err, q)
			}
			plan := strings.Join(lines, "\n")
			if !strings.Contains(plan, "Index Scan using "+c.table+"_pkey") || strings.Contains(plan, "Sort") {
				t.Errorf("%s, %s page: want a scan of the primary key and no sort, got\n%s", c.name(), page, plan)
			}
		}
	}
}
