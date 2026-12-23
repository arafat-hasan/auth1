package relay_test

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	amqp091 "github.com/rabbitmq/amqp091-go"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/ops"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
	"github.com/arafat-hasan/auth1/internal/testing/rabbitmqtest"
	"github.com/arafat-hasan/auth1/internal/worker/relay"
)

// evEnv is a migrated database with the accounts repository and the outbox writer as auth1_app,
// on one pool, for use cases that write events.
type evEnv struct {
	*pgEnv
	accounts *postgres.Accounts
	n        atomic.Int64
}

func newEvEnv(t *testing.T) *evEnv {
	t.Helper()
	e := newPGEnv(t)
	appDB := open(t, e.appDSN)
	e.uow = postgres.NewUnitOfWork(appDB, 5*time.Second, noop.NewTracerProvider())
	e.outbox = postgres.NewOutbox(appDB, system.UUIDv7{})
	key := func() string {
		b := make([]byte, crypto.KeySize)
		if _, err := crand.Read(b); err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	ring, err := crypto.ParseKeyring(fmt.Appendf(nil, "keys:\n  - {id: 1, key: %q, state: active}\n", key()), crypto.StateDecrypt)
	if err != nil {
		t.Fatal(err)
	}
	bk, err := crypto.ParseKey([]byte(key()))
	if err != nil {
		t.Fatal(err)
	}
	bidx, err := crypto.NewBlindIndex(bk)
	if err != nil {
		t.Fatal(err)
	}
	return &evEnv{pgEnv: e, accounts: postgres.NewAccounts(appDB, crypto.NewFieldCrypto(ring), bidx)}
}

// exec runs a statement as superuser.
func (e *evEnv) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := e.su.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

// account creates a pending account and returns its id.
func (e *evEnv) account(t *testing.T) uuid.UUID {
	t.Helper()
	n := e.n.Add(1)
	a := account.NewAccount{
		ID: uuid.Must(uuid.NewV7()), DisplayName: "Ada", Locale: "en", RegisteredVia: "web",
		Password:    &account.PasswordCredential{Hash: "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA", PepperKID: "1"},
		Identifiers: []account.NewIdentifier{{ID: uuid.Must(uuid.NewV7()), Type: "email", Value: fmt.Sprintf("a%d@example.org", n)}},
	}
	if err := e.uow.Do(t.Context(), func(ctx context.Context) error { return e.accounts.Create(ctx, a) }); err != nil {
		t.Fatal(err)
	}
	return a.ID
}

// emit writes n events about the account in one use case's transaction, under its lock.
func (e *evEnv) emit(ctx context.Context, accountID uuid.UUID, n int) error {
	return e.uow.Do(ctx, func(ctx context.Context) error {
		if _, err := e.accounts.GetForUpdate(ctx, accountID); err != nil {
			return err
		}
		for range n {
			if err := e.outbox.Event(ctx, app.EventPasswordChanged, accountID,
				map[string]any{"account_id": accountID, "actor": app.AccountActor(accountID)}); err != nil {
				return err
			}
		}
		return nil
	})
}

// versions returns the account's event versions, in order.
func (e *evEnv) versions(t *testing.T, accountID uuid.UUID) []int64 {
	t.Helper()
	var vs []int64
	if err := e.su.NewRaw("SELECT account_version FROM outbox WHERE destination = 'event' AND subject = ? ORDER BY account_version",
		accountID).Scan(t.Context(), &vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

// eventOutbox returns the event relay's view of the outbox on a pool of its own, as another
// replica has.
func (e *evEnv) eventOutbox(t *testing.T) *postgres.EventOutbox {
	t.Helper()
	db := open(t, e.appDSN)
	return postgres.NewEventOutbox(db, postgres.NewUnitOfWork(db, 5*time.Second, noop.NewTracerProvider()))
}

// publisher runs a publisher to url and exchange until the test ends.
func publisher(t *testing.T, url, exchange string, timeout time.Duration) *amqp.Publisher {
	t.Helper()
	path := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(path, []byte(url), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := amqp.NewPublisher(amqp.Options{
		URLFile: config.NewSecretFile(path), Env: config.EnvDevelopment, Exchange: exchange, Source: "/auth1",
		PublishTimeout: timeout, Logger: slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = p.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	waitUntil(t, "the broker connection", 60*time.Second, p.Connected)
	return p
}

func waitUntil(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// relayOpts are the event relay's options for the container tests: a fast poll.
func relayOpts(o app.EventOutbox, p app.EventPublisher) relay.EventOptions {
	return relay.EventOptions{
		Outbox: o, Publisher: p, PollInterval: 20 * time.Millisecond, BatchSize: 100, MaxAttempts: 20,
		PublishTimeout: 2 * time.Second, Logger: slog.New(slog.DiscardHandler),
	}
}

// received is one event as a consumer got it.
type received struct {
	ID             uuid.UUID `json:"id"`
	Subject        uuid.UUID `json:"subject"`
	AccountVersion int64     `json:"accountversion"`
}

// collector reads deliveries, checks each body against the contract and keeps them in order.
type collector struct {
	mu  sync.Mutex
	got []received
}

func collect(t *testing.T, deliveries <-chan amqp091.Delivery) *collector {
	t.Helper()
	v := eventtest.New(t)
	c := &collector{}
	go func() {
		for d := range deliveries {
			if err := v.Validate(d.Body); err != nil {
				t.Errorf("event body: %v", err)
			}
			var r received
			if err := json.Unmarshal(d.Body, &r); err != nil {
				t.Errorf("event body: %v", err)
				continue
			}
			c.mu.Lock()
			c.got = append(c.got, r)
			c.mu.Unlock()
		}
	}()
	return c
}

func (c *collector) all() []received {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]received(nil), c.got...)
}

// byAccount returns, per account, the versions in arrival order, each event id counted once.
func (c *collector) byAccount() map[uuid.UUID][]int64 {
	seen := map[uuid.UUID]bool{}
	out := map[uuid.UUID][]int64{}
	for _, r := range c.all() {
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		out[r.Subject] = append(out[r.Subject], r.AccountVersion)
	}
	return out
}

func (c *collector) waitFor(t *testing.T, timeout time.Duration, want map[uuid.UUID][]int64) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := c.byAccount()
		done := true
		for a, vs := range want {
			if len(got[a]) < len(vs) {
				done = false
			}
		}
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %v: got %d accounts' events, want %d", timeout, len(got), len(want))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// runRelay runs an event relay until the test ends or stop is called.
func runRelay(t *testing.T, o relay.EventOptions) (stop func()) {
	t.Helper()
	r, err := relay.NewEvents(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return stop
}

// TestT29TwoRelaysOrder is SDD T-29: with two relays and concurrent changes, each account's events
// reach the broker in accountversion order, and a parked event holds back only its own account
// until an operator retries it.
func TestT29TwoRelaysOrder(t *testing.T) {
	t.Parallel()
	e := newEvEnv(t)
	url, ex := rabbitmqtest.URL(t), rabbitmqtest.Exchange(t)
	c := collect(t, rabbitmqtest.Consume(t, url, ex))

	accounts := make([]uuid.UUID, 10)
	for i := range accounts {
		accounts[i] = e.account(t)
	}
	parkedAccount := accounts[0]
	if err := e.emit(t.Context(), parkedAccount, 1); err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE outbox SET parked_at = now(), last_error = 'parked: test' WHERE subject = ?", parkedAccount)

	for range 2 {
		runRelay(t, relayOpts(e.eventOutbox(t), publisher(t, url, ex, 5*time.Second)))
	}

	var wg sync.WaitGroup
	const writers, transactions = 16, 200
	var failed atomic.Int64
	for w := range writers {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(w), 29)) //nolint:gosec // test workload
			for range transactions / writers {
				a := accounts[r.IntN(len(accounts))]
				if err := e.emit(t.Context(), a, 1+r.IntN(3)); err != nil {
					failed.Add(1)
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if failed.Load() > 0 {
		t.FailNow()
	}

	want := map[uuid.UUID][]int64{}
	for _, a := range accounts[1:] {
		want[a] = e.versions(t, a)
	}
	c.waitFor(t, time.Minute, want)
	got := c.byAccount()
	for _, a := range accounts[1:] {
		if !slices.Equal(want[a], got[a]) {
			t.Errorf("account %v: versions %v, want %v", a, got[a], want[a])
		}
	}
	if len(got[parkedAccount]) != 0 {
		t.Fatalf("the parked account's events went out: %v", got[parkedAccount])
	}

	// The operator retries the parked event: the account's events follow, complete and in order.
	var parkedID uuid.UUID
	if err := e.su.QueryRowContext(t.Context(), "SELECT id FROM outbox WHERE subject = ? AND parked_at IS NOT NULL", parkedAccount).
		Scan(&parkedID); err != nil {
		t.Fatal(err)
	}
	appDB := open(t, e.appDSN)
	operator, err := ops.NewOutbox(postgres.NewParkedOutbox(appDB),
		postgres.NewUnitOfWork(appDB, 5*time.Second, noop.NewTracerProvider()), postgres.NewAudit(appDB))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := operator.Retry(t.Context(), "alice", parkedID); err != nil {
		t.Fatal(err)
	}
	want = map[uuid.UUID][]int64{parkedAccount: e.versions(t, parkedAccount)}
	c.waitFor(t, time.Minute, want)
	if got := c.byAccount()[parkedAccount]; !slices.Equal(want[parkedAccount], got) {
		t.Errorf("parked account: versions %v, want %v", got, want[parkedAccount])
	}
}

// crashOutbox is a relay's outbox that dies at the worst moment: once the broker has confirmed an
// event, before published_at is set (SDD R-2).
type crashOutbox struct {
	app.EventOutbox
	crashed chan struct{}
	once    sync.Once
}

func (c *crashOutbox) Publish(context.Context, app.ClaimedEvent) error {
	c.once.Do(func() { close(c.crashed) })
	return errors.New("crashed")
}

// TestR2CrashAfterConfirm is SDD R-2: a relay killed between the broker's confirm and setting
// published_at leaves the event leased; when the lease ends another relay publishes it again with
// the same id, and the account's order holds.
func TestR2CrashAfterConfirm(t *testing.T) {
	t.Parallel()
	e := newEvEnv(t)
	url, ex := rabbitmqtest.URL(t), rabbitmqtest.Exchange(t)
	c := collect(t, rabbitmqtest.Consume(t, url, ex))
	a := e.account(t)
	if err := e.emit(t.Context(), a, 3); err != nil {
		t.Fatal(err)
	}
	versions := e.versions(t, a)

	crashing := &crashOutbox{EventOutbox: e.eventOutbox(t), crashed: make(chan struct{})}
	o1 := relayOpts(crashing, publisher(t, url, ex, time.Second))
	o1.PublishTimeout, o1.Lease = time.Second, 4*time.Second
	stop1 := runRelay(t, o1)
	select {
	case <-crashing.crashed:
	case <-time.After(30 * time.Second):
		t.Fatal("relay 1 did not publish")
	}
	// Relay 1 dies: its event stays leased and unpublished, so the account's later events stay
	// unclaimable meanwhile.
	stop1()

	runRelay(t, relayOpts(e.eventOutbox(t), publisher(t, url, ex, 5*time.Second)))
	deadline := time.Now().Add(30 * time.Second)
	for len(c.all()) < 4 {
		if time.Now().After(deadline) {
			t.Fatalf("received %v, want 4 events", c.all())
		}
		time.Sleep(50 * time.Millisecond)
	}
	got := c.all()
	var gotVersions []int64
	for _, r := range got {
		gotVersions = append(gotVersions, r.AccountVersion)
	}
	wantVersions := []int64{versions[0], versions[0], versions[1], versions[2]}
	if !slices.Equal(gotVersions, wantVersions) || got[0].ID != got[1].ID {
		t.Errorf("received %+v, want the first event twice with one id, then the rest in order", got)
	}
	var attempts int
	var published bool
	if err := e.su.QueryRowContext(t.Context(), "SELECT attempts, published_at IS NOT NULL FROM outbox WHERE id = ?", got[0].ID).
		Scan(&attempts, &published); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || !published {
		t.Errorf("first event: attempts %d, published %v; want 2, true", attempts, published)
	}
}

// TestEventsBrokerOutage checks SDD §13's broker-down case: events wait in the outbox, no
// attempt is spent and nothing is parked, the backlog's age shows the wait, and when the broker
// is back every event goes out in order.
func TestEventsBrokerOutage(t *testing.T) {
	t.Parallel()
	e := newEvEnv(t)
	s := rabbitmqtest.NewServer(t)
	ex := rabbitmqtest.Exchange(t)

	// A durable queue, so it and the events published to it outlive the broker's restart.
	conn, err := amqp091.Dial(s.URL())
	if err != nil {
		t.Fatal(err)
	}
	ch, err := conn.Channel()
	if err != nil {
		t.Fatal(err)
	}
	queue := ex + ".outage"
	if err := ch.ExchangeDeclare(ex, "topic", true, false, false, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.QueueDeclare(queue, true, false, false, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := ch.QueueBind(queue, "#", ex, false, nil); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	age, err := meter.Float64Gauge("auth1_outbox_age_seconds")
	if err != nil {
		t.Fatal(err)
	}
	p := publisher(t, s.URL(), ex, 2*time.Second)
	o := relayOpts(e.eventOutbox(t), p)
	o.Age, o.StatsInterval = age, 50*time.Millisecond
	runRelay(t, o)

	s.Stop(t)
	waitUntil(t, "the disconnection", 30*time.Second, func() bool { return !p.Connected() })
	a, b := e.account(t), e.account(t)
	if err := e.emit(t.Context(), a, 3); err != nil {
		t.Fatal(err)
	}
	if err := e.emit(t.Context(), b, 2); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	var touched int
	if err := e.su.QueryRowContext(t.Context(),
		"SELECT count(*) FROM outbox WHERE destination = 'event' AND (attempts > 0 OR parked_at IS NOT NULL OR published_at IS NOT NULL)").
		Scan(&touched); err != nil {
		t.Fatal(err)
	}
	if touched != 0 {
		t.Errorf("%d events claimed, parked or published while the broker was down", touched)
	}
	waitUntil(t, "the backlog's age", 10*time.Second, func() bool {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(t.Context(), &rm); err != nil {
			t.Fatal(err)
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				for _, dp := range m.Data.(metricdata.Gauge[float64]).DataPoints {
					if d, _ := dp.Attributes.Value("destination"); d.AsString() == "event" && dp.Value > 0 {
						return true
					}
				}
			}
		}
		return false
	})

	s.Start(t)
	conn, err = amqp091.Dial(s.URL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ch, err = conn.Channel()
	if err != nil {
		t.Fatal(err)
	}
	deliveries, err := ch.Consume(queue, "", true, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := collect(t, deliveries)
	want := map[uuid.UUID][]int64{a: e.versions(t, a), b: e.versions(t, b)}
	c.waitFor(t, 2*time.Minute, want)
	got := c.byAccount()
	for acc, vs := range want {
		if !slices.Equal(vs, got[acc]) {
			t.Errorf("account %v: versions %v, want %v", acc, got[acc], vs)
		}
	}
}

// TestEventsNoTransactionDuringPublish checks G-4: while a publish waits on the broker, the relay
// holds no transaction open, and so no lock on the claimed row. The relay has one publisher and no
// stats tick, so it touches the database not at all while that publisher is busy.
func TestEventsNoTransactionDuringPublish(t *testing.T) {
	t.Parallel()
	e := newEvEnv(t)
	a := e.account(t)
	if err := e.emit(t.Context(), a, 1); err != nil {
		t.Fatal(err)
	}
	p := fakes.NewEventPublisher()
	release := p.Block()
	defer release()
	o := relayOpts(e.eventOutbox(t), p)
	o.Publishers, o.StatsInterval = 1, time.Hour
	runRelay(t, o)
	select {
	case <-p.Entered():
	case <-time.After(30 * time.Second):
		t.Fatal("the relay did not publish")
	}
	var open int
	if err := e.su.QueryRowContext(t.Context(), `
		SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND backend_type = 'client backend'
		  AND state LIKE 'idle in transaction%'`).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 0 {
		t.Errorf("%d transactions idle during the publish", open)
	}
	// The claimed row is not locked: a transaction that holds it would make NOWAIT fail.
	tx, err := e.su.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(t.Context(),
		"SELECT id FROM outbox WHERE destination = 'event' AND subject = ? FOR UPDATE NOWAIT", a); err != nil {
		t.Errorf("the claimed row is locked during the publish: %v", err)
	}
}
