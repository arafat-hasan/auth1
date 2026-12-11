package relay_test

import (
	"os"
	"testing"

	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
	"github.com/arafat-hasan/auth1/internal/testing/rabbitmqtest"
)

func TestMain(m *testing.M) {
	os.Exit(pgtest.Run(func() int { return rabbitmqtest.Run(m.Run) }))
}
