package redistest

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/testing/dockertest"
)

// TestStartNotReady: a container that never gets ready is reported by its own error, not by a panic
// in the clean-up, and is removed, since the caller gets none to terminate.
func TestStartNotReady(t *testing.T) {
	t.Parallel()
	dockertest.Check(t)
	notReady := errors.New("not ready")
	var addr string
	ctr, _, err := start(func(_ context.Context, a string) error {
		addr = a
		return notReady
	})
	if !errors.Is(err, notReady) || ctr != nil {
		t.Fatalf("start = %v, %v; want no container and the readiness error", ctr, err)
	}
	if c, err := net.DialTimeout("tcp", addr, 5*time.Second); err == nil {
		_ = c.Close()
		t.Errorf("%s still accepts connections; want the container removed", addr)
	}
}
