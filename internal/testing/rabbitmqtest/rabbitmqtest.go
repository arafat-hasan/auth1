package rabbitmqtest

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	tcrabbitmq "github.com/testcontainers/testcontainers-go/modules/rabbitmq"

	"github.com/arafat-hasan/auth1/internal/testing/dockertest"
)

// Image is the RabbitMQ image the containers run.
const Image = "rabbitmq:4-alpine"

// startTimeout bounds starting a container and waiting for it to accept a connection.
const startTimeout = 3 * time.Minute

// stopTimeout bounds removing the shared container when the test binary ends.
const stopTimeout = time.Minute

// The package's shared container, started once per test binary. Main removes it after the tests,
// as pgtest.Main does, since the testcontainers reaper cannot be relied on.
var (
	inMain atomic.Bool

	sharedOnce sync.Once
	sharedCtr  *tcrabbitmq.RabbitMQContainer
	sharedURL  string
	sharedErr  error

	exchangeCounter atomic.Int64
)

// Main runs the package's tests and then removes its shared container. Each test package that uses
// URL calls it from its TestMain:
//
//	func TestMain(m *testing.M) { rabbitmqtest.Main(m) }
//
// A failure to remove the container fails the run, so a leak is not missed.
func Main(m *testing.M) { os.Exit(Run(m.Run)) }

// Run is Main for a TestMain that combines helpers, as pgtest.Run: it runs run, removes the shared
// container and returns the exit code.
func Run(run func() int) int {
	inMain.Store(true)
	code := run()
	if sharedCtr != nil {
		ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
		err := sharedCtr.Terminate(ctx)
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "rabbitmqtest: remove %s container: %v\n", Image, err)
			if code == 0 {
				code = 1
			}
		}
	}
	return code
}

// URL returns the AMQP URL of the package's shared container.
func URL(t testing.TB) string {
	t.Helper()
	if !inMain.Load() {
		t.Fatal("rabbitmqtest: the test package's TestMain must call rabbitmqtest.Main")
	}
	dockertest.Check(t)
	sharedOnce.Do(func() { sharedCtr, sharedURL, sharedErr = start(waitDial) })
	if sharedErr != nil {
		t.Fatalf("rabbitmqtest: %v", sharedErr)
	}
	return sharedURL
}

// Exchange returns an exchange name no other call in this test binary returns, so tests sharing
// the broker do not share exchanges. Nothing declares it.
func Exchange(t testing.TB) string {
	t.Helper()
	return "test.events." + strconv.FormatInt(exchangeCounter.Add(1), 10)
}

// start runs a container and returns it with its AMQP URL once ready, which waits until it
// accepts a connection, returns nil. On an error it removes the container itself, since the caller gets
// none. The container is not a named result: a return would set it to nil before the deferred
// clean-up uses it.
func start(ready func(ctx context.Context, u string) error) (_ *tcrabbitmq.RabbitMQContainer, _ string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	ctr, err := tcrabbitmq.Run(ctx, Image)
	if ctr != nil {
		defer func() {
			if err != nil {
				_ = ctr.Terminate(context.Background())
			}
		}()
	}
	if err != nil {
		return nil, "", fmt.Errorf("start %s: %w", Image, err)
	}
	u, err := endpoint(ctx, ctr)
	if err != nil {
		return nil, "", err
	}
	if err := ready(ctx, u); err != nil {
		return nil, "", err
	}
	return ctr, u, nil
}

func endpoint(ctx context.Context, ctr *tcrabbitmq.RabbitMQContainer) (string, error) {
	u, err := ctr.AmqpURL(ctx)
	if err != nil {
		return "", fmt.Errorf("endpoint: %w", err)
	}
	return u + "/", nil
}

// waitDial returns once u accepts an AMQP connection, or ctx's end.
func waitDial(ctx context.Context, u string) error {
	for {
		c, err := amqp.DialConfig(u, amqp.Config{Dial: amqp.DefaultDial(2 * time.Second)})
		if err == nil {
			return c.Close()
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%s not ready: %w", Image, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Server is a RabbitMQ container of its own, for tests that stop and start it. Its URL goes
// through a local proxy, so it stays the same when a restart moves the container's mapped port.
type Server struct {
	ctr   *tcrabbitmq.RabbitMQContainer
	proxy *dockertest.Proxy
	user  *url.Userinfo
}

// NewServer starts a dedicated container, removed when the test ends.
func NewServer(t testing.TB) *Server {
	t.Helper()
	dockertest.Check(t)
	ctr, u, err := start(waitDial)
	if err != nil {
		t.Fatalf("rabbitmqtest: %v", err)
	}
	t.Cleanup(func() { _ = ctr.Terminate(context.Background()) })
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatalf("rabbitmqtest: %v", err)
	}
	p, err := dockertest.NewProxy(parsed.Host)
	if err != nil {
		t.Fatalf("rabbitmqtest: %v", err)
	}
	t.Cleanup(p.Close)
	return &Server{ctr: ctr, proxy: p, user: parsed.User}
}

// URL returns the server's AMQP URL, valid across restarts.
func (s *Server) URL() string {
	return (&url.URL{Scheme: "amqp", User: s.user, Host: s.proxy.Addr(), Path: "/"}).String()
}

// Stop stops the container and drops every connection through the proxy.
func (s *Server) Stop(t testing.TB) {
	t.Helper()
	timeout := 10 * time.Second
	if err := s.ctr.Stop(context.Background(), &timeout); err != nil {
		t.Fatalf("rabbitmqtest: stop: %v", err)
	}
	s.proxy.DropAll()
}

// Start starts the container again and returns once it accepts a connection.
func (s *Server) Start(t testing.TB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	if err := s.ctr.Start(ctx); err != nil {
		t.Fatalf("rabbitmqtest: start: %v", err)
	}
	u, err := endpoint(ctx, s.ctr)
	if err != nil {
		t.Fatalf("rabbitmqtest: %v", err)
	}
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatalf("rabbitmqtest: %v", err)
	}
	s.proxy.SetTarget(parsed.Host)
	if err := waitDial(ctx, s.URL()); err != nil {
		t.Fatalf("rabbitmqtest: %v", err)
	}
}

// Pause stops passing the clients' traffic to the broker, as a broker that stops reading does;
// its replies still arrive. Resume undoes it; Stop ends it too.
func (s *Server) Pause() { s.proxy.Pause() }

// Resume undoes Pause.
func (s *Server) Resume() { s.proxy.Resume() }

// Alarm raises (on) or clears a memory alarm: while it is raised, the broker blocks publishing
// connections (connection.blocked) and stops reading from them.
func (s *Server) Alarm(t testing.TB, on bool) {
	t.Helper()
	watermark := "0.6"
	if on {
		watermark = "0.00001"
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code, out, err := s.ctr.Exec(ctx, []string{"rabbitmqctl", "set_vm_memory_high_watermark", watermark})
	if err != nil {
		t.Fatalf("rabbitmqtest: alarm: %v", err)
	}
	if code != 0 {
		b, _ := io.ReadAll(out)
		t.Fatalf("rabbitmqtest: alarm: exit %d: %s", code, b)
	}
}

// Consume declares exchange as auth1 does (topic, durable), binds an exclusive queue to it with
// "#" and returns what arrives, until the test ends. Messages are acknowledged on receipt.
func Consume(t testing.TB, u, exchange string) <-chan amqp.Delivery {
	t.Helper()
	conn, err := amqp.Dial(u)
	if err != nil {
		t.Fatalf("rabbitmqtest: dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ch, err := conn.Channel()
	if err != nil {
		t.Fatalf("rabbitmqtest: channel: %v", err)
	}
	if err := ch.ExchangeDeclare(exchange, "topic", true, false, false, false, nil); err != nil {
		t.Fatalf("rabbitmqtest: declare %s: %v", exchange, err)
	}
	q, err := ch.QueueDeclare("", false, true, true, false, nil)
	if err != nil {
		t.Fatalf("rabbitmqtest: queue: %v", err)
	}
	if err := ch.QueueBind(q.Name, "#", exchange, false, nil); err != nil {
		t.Fatalf("rabbitmqtest: bind: %v", err)
	}
	got, err := ch.Consume(q.Name, "", true, true, false, false, nil)
	if err != nil {
		t.Fatalf("rabbitmqtest: consume: %v", err)
	}
	return got
}
