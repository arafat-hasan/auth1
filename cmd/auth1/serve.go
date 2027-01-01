package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/crypto/argon2id"
	"github.com/arafat-hasan/auth1/internal/adapters/keyring"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/redis"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
	"github.com/arafat-hasan/auth1/internal/http/health"
	"github.com/arafat-hasan/auth1/internal/http/middleware"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/middleware/caller"
	"github.com/arafat-hasan/auth1/internal/http/middleware/idempotency"
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/http/server"
	"github.com/arafat-hasan/auth1/internal/telemetry"
	"github.com/arafat-hasan/auth1/internal/worker/relay"
)

// The stop sequence on SIGTERM: /readyz fails for drainDelay, so load balancers stop sending
// requests, then the servers get shutdownTimeout to finish the requests in flight (the write
// timeout, which no response outlives), then telemetry gets telemetryTimeout to flush. The total,
// 25s, stays within Kubernetes' default 30s grace period (TDD-08 §8).
const (
	drainDelay       = 5 * time.Second
	shutdownTimeout  = server.WriteTimeout
	telemetryTimeout = 5 * time.Second
)

// pingTimeout bounds the PostgreSQL and Redis readiness checks.
const pingTimeout = time.Second

// errDraining is the draining check's error once shutdown has begun.
var errDraining = errors.New("shutting down")

// serveDeps are what serve would otherwise take from the operating system. Tests replace them.
type serveDeps struct {
	listen           func(network, addr string) (net.Listener, error)
	drainDelay       time.Duration
	shutdownTimeout  time.Duration
	telemetryTimeout time.Duration
	// resolver replaces the delivery adapter's in-process resolver when set; the hook keeps the
	// real one.
	resolver app.DeliveryResolver
	// jobEvery replaces every job's interval when above 0.
	jobEvery time.Duration
	// jwksClient fetches service clients' jwks_uri; nil uses clientkeys.HTTPClient.
	jwksClient *http.Client
	// smtpRootCAs verify the direct adapter's mail server; nil uses the system roots.
	smtpRootCAs *x509.CertPool
}

func defaultServeDeps() serveDeps {
	return serveDeps{
		listen: net.Listen, drainDelay: drainDelay,
		shutdownTimeout: shutdownTimeout, telemetryTimeout: telemetryTimeout,
	}
}

// newServeCmd builds "auth1 serve". environ supplies the AUTH1_ overrides (os.Environ in main).
func newServeCmd(environ func() []string, info buildInfo, deps serveDeps) *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the HTTP API until SIGINT or SIGTERM",
		Long: "Load and validate the configuration, then serve the HTTP API on http.listen and the " +
			"metrics on telemetry.metrics_listen. On SIGINT or SIGTERM, /readyz fails for 5s, then " +
			"requests in flight get 15s to finish and telemetry 5s to flush.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return serve(cmd, path, environ(), info, deps)
		},
	}
	cmd.Flags().StringVar(&path, "config", "", "configuration file (YAML)")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}

// serve runs the servers until the command's context ends (main cancels it on SIGINT or SIGTERM).
func serve(cmd *cobra.Command, path string, environ []string, info buildInfo, deps serveDeps) (err error) {
	ctx := cmd.Context()
	cfg, problems, err := loadConfig(path, environ)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	// serve refuses a policy, a type table or a deny-list that start-up rejects.
	registry, problems := loadIdentifiers(cfg)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	types, problems := loadMessageTypes(cfg)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	policy, problems := loadPasswordPolicy(cfg)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	recoveryOn, problems := loadRecovery(cfg, registry)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	if problems := loadSignInCodes(cfg, registry); len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	bootstrapOptions, problems := loadBootstrap(cfg, registry)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	callers, problems := loadServiceAuth(cfg)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	tel, err := telemetry.New(ctx, cfg.Telemetry, telemetry.BuildInfo{Version: info.Version})
	if err != nil {
		return err
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deps.telemetryTimeout)
		defer cancel()
		if serr := tel.Shutdown(sctx); serr != nil {
			err = errors.Join(err, fmt.Errorf("telemetry: %w", serr))
		}
	}()
	logger := tel.Logger()
	slog.SetDefault(logger)
	warnSidecars(logger, cfg.ServiceAuth.Mesh.TrustedSidecarCIDRs)
	warnResolverCallers(logger, cfg)
	warnDenyList(logger, cfg, policy)
	otel.SetTextMapPropagator(tel.Propagator())

	metrics := telemetry.NewMetrics(tel.MeterProvider())
	keyringInvalid, err := metrics.Gauge("auth1_keyring_invalid")
	if err != nil {
		return err
	}
	keys, problems := loadCryptoKeys(cfg, logger, keyringInvalid)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	clientKeys, problems := loadClientKeys(cfg, deps.jwksClient, logger)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	directParts, problems := loadDirect(cfg, registry, types, deps.smtpRootCAs, logger)
	if len(problems) > 0 {
		return printProblems(cmd.ErrOrStderr(), problems)
	}
	publisher, err := loadPublisher(cfg, logger)
	if err != nil {
		return err
	}
	if publisher == nil {
		logger.Warn("amqp.url_file is empty: the event relay is off, and events wait in the outbox")
	}

	// The pools connect on first use, so serve starts while PostgreSQL is down; /readyz reports it
	// through a probe pool of its own, so busy request connections do not fail readiness. They
	// close after the servers have shut down (deferred after telemetry, so they close first).
	poolWait, err := metrics.Histogram("auth1_db_pool_wait_seconds")
	if err != nil {
		return err
	}
	db, err := postgres.Open(cfg.Database, cfg.App.Environment, postgres.WithWait(poolWait))
	if err != nil {
		return err
	}
	defer func() {
		if cerr := db.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close database pool: %w", cerr))
		}
	}()
	probe, err := postgres.OpenProbe(cfg.Database, cfg.App.Environment)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := probe.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close database probe: %w", cerr))
		}
	}()

	duration, err := metrics.Histogram("http.server.request.duration")
	if err != nil {
		return err
	}
	jwksKeys, err := metrics.Gauge("auth1_jwks_keys")
	if err != nil {
		return err
	}
	keyProblems, err := metrics.Gauge("auth1_signing_key_problem")
	if err != nil {
		return err
	}
	if err := startCounters(ctx, metrics, callers.Callers); err != nil {
		return err
	}
	hasher, err := newHasher(cfg.Passwords.Argon2, keys.pepper, metrics)
	if err != nil {
		return err
	}
	kr, err := keyring.New(ctx, cfg.Keys.KeyringFile.Path(), postgres.NewSigningKeys(db), keyring.Options{
		MinPublishBeforeUse: cfg.Keys.MinPublishBeforeUse, AccessTTL: cfg.Tokens.AccessTTL,
		Logger: logger, Keys: jwksKeys, Problems: keyProblems,
	})
	if err != nil {
		return err
	}
	limits, rds, err := newRateLimits(cfg, metrics)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := rds.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close redis client: %w", cerr))
		}
	}()
	ips, err := clientip.New(cfg.HTTP.TrustedProxies)
	if err != nil {
		return err
	}
	// The relay hands the adapter its rows; capture (and later direct) resolves them in process.
	resolver, err := newResolver(cfg, db, crypto.NewFieldCrypto(keys.fields), logger)
	if err != nil {
		return err
	}
	var inProcess app.DeliveryResolver = resolver
	if deps.resolver != nil {
		inProcess = deps.resolver
	}
	delivery, devRoutes, err := newDelivery(cfg, inProcess, system.Clock{}, directParts, logger)
	if err != nil {
		return err
	}
	resolverRequests, err := metrics.Counter("auth1_resolver_requests_total")
	if err != nil {
		return err
	}
	deliveries, listener, err := newDeliveryRelay(cfg, db, delivery, metrics, tel.TracerProvider(), logger)
	if err != nil {
		return err
	}
	var events *relay.Events
	if publisher != nil {
		if events, err = newEventRelay(cfg, db, listener, publisher, metrics, tel.TracerProvider(), logger); err != nil {
			return err
		}
	}
	outcomes, err := newOutcomes(cfg, metrics)
	if err != nil {
		return err
	}
	parts := registrationParts{
		cfg: cfg, db: db, keys: keys, registry: registry, types: types, policy: policy,
		hasher: hasher, limits: limits, tracing: tel.TracerProvider(), logger: logger, outcomes: outcomes,
	}
	signIn, err := newSignIn(parts, kr)
	if err != nil {
		return err
	}
	ports, err := newCredentialPorts(parts)
	if err != nil {
		return err
	}
	reauth, err := newReauthentication(parts, ports)
	if err != nil {
		return err
	}
	identifierChange, err := newIdentifierChange(parts, ports, reauth)
	if err != nil {
		return err
	}
	registration, err := newRegistration(parts, signIn, identifierChange)
	if err != nil {
		return err
	}
	invitations, err := newInvitations(parts, registration)
	if err != nil {
		return err
	}
	var bootstrap *app.Bootstrap
	if bootstrapOptions != nil {
		if bootstrap, err = newBootstrap(parts, invitations, *bootstrapOptions); err != nil {
			return err
		}
	}
	scheduler, leader, err := newJobs(jobParts{cfg: cfg, db: db, keys: keys, metrics: metrics, outcomes: outcomes,
		tracing: tel.TracerProvider(), logger: logger, bootstrap: bootstrap, every: deps.jobEvery})
	if err != nil {
		return err
	}
	defer func() {
		if cerr := leader.Close(context.WithoutCancel(ctx)); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}()
	enrolment, err := newEnrolment(parts, signIn)
	if err != nil {
		return err
	}
	refresh, err := newRefresh(parts, kr)
	if err != nil {
		return err
	}
	var recovery *app.Recovery
	if recoveryOn {
		if recovery, err = newRecovery(parts); err != nil {
			return err
		}
	} else {
		logger.Warn(recoveryOffWarning)
	}
	directory, err := newDirectory(parts)
	if err != nil {
		return err
	}
	introspection, err := newIntrospection(parts, kr)
	if err != nil {
		return err
	}
	introspections, err := metrics.Counter("auth1_introspections_total")
	if err != nil {
		return err
	}
	mode := cfg.ServiceAuth.Mode
	api, err := handlers.NewAPI(kr, handlers.MetadataOptions{
		Issuer: cfg.HTTP.Issuer, BasePath: cfg.HTTP.BasePath,
		ClientCredentials: mode == config.ServiceAuthClientCredentials || mode == config.ServiceAuthBoth,
	}, registration, signIn)
	if err != nil {
		return err
	}
	api.WithResolver(resolver, resolverRequests)
	if recovery != nil { // a nil *app.Recovery in the interface would not read as none
		api.WithRecovery(recovery)
	}
	api.WithEnrolment(enrolment)
	api.WithDirectory(directory)
	api.WithIntrospection(introspection, introspections)
	api.WithRefresh(refresh)
	me, err := newMe(parts)
	if err != nil {
		return err
	}
	api.WithMe(me)
	mySessions, err := newMySessions(parts)
	if err != nil {
		return err
	}
	api.WithMySessions(mySessions)
	passwordChange, err := newPasswordChange(parts, ports, reauth)
	if err != nil {
		return err
	}
	api.WithPasswordChange(passwordChange)
	api.WithIdentifierChange(identifierChange)
	myTOTP, err := newMyTOTP(parts, ports, reauth)
	if err != nil {
		return err
	}
	api.WithMyTOTP(myTOTP)
	pw := problem.New(logger)
	accountControl, err := newAccountControl(parts)
	if err != nil {
		return err
	}
	api.WithAccountControl(accountControl, pw)
	supportChange, err := newSupportChange(parts, identifierChange)
	if err != nil {
		return err
	}
	api.WithSupportChange(supportChange, pw)
	api.WithInvitations(invitations, pw)
	if clientKeys != nil {
		grant, verifier, err := newClientCredentials(cfg, db, clientKeys, kr, limits, tel.TracerProvider(), logger)
		if err != nil {
			return err
		}
		api.WithClientCredentials(grant)
		callers.Tokens = verifier
	}
	var draining atomic.Bool
	checks := health.New(logger)
	checks.Register(checkDraining, func(context.Context) error {
		if draining.Load() {
			return errDraining
		}
		return nil
	}, true)
	checks.Register("postgres", postgres.Ping(probe, pingTimeout), true)
	checks.Register("keyring", kr.Ready, true)
	// Redis is reported but never fails readiness: its limits fail open (SDD D-19, TDD-07 §8).
	checks.Register("redis", redis.Ping(rds, pingTimeout), false)
	// The broker is reported but never fails readiness: events wait in the outbox (SDD D-19, §13).
	if publisher != nil {
		checks.Register("broker", publisher.Ready, false)
	}
	gauges, err := newStats(checks, ports.flows, metrics, logger)
	if err != nil {
		return err
	}

	listeners, err := bind(deps.listen, cfg.HTTP.Listen, cfg.Telemetry.MetricsListen)
	if err != nil {
		return err
	}
	if callers.Denied, err = metrics.Counter("auth1_service_calls_denied_total"); err != nil {
		return err
	}
	callers.Problems, callers.Audit, callers.Logger = pw, postgres.NewAudit(db), logger
	warnServiceAuth(logger, callers)
	services, err := caller.New(callers)
	if err != nil {
		return err
	}
	requestMAC, err := crypto.NewMAC(keys.mac)
	if err != nil {
		return err
	}
	idempotent, err := idempotency.New(idempotency.Options{Match: gen.IdempotentRoute(cfg.HTTP.BasePath), Problems: pw, MAC: requestMAC})
	if err != nil {
		return err
	}
	web, err := browser.New(browser.Options{Origins: allowedOrigins(cfg), Match: gen.Match(cfg.HTTP.BasePath), Problems: pw})
	if err != nil {
		return err
	}
	bearers, err := newBearer(parts, kr, pw)
	if err != nil {
		return err
	}
	router := server.NewRouter(server.Options{
		BasePath:        cfg.HTTP.BasePath,
		Logger:          logger,
		Problems:        pw,
		TracerProvider:  tel.TracerProvider(),
		Propagator:      tel.Propagator(),
		RequestDuration: duration,
		Health:          checks,
		Routes:          gen.Routes(api, pw),
		ClientIP:        ips,
		// CORS first, so every answer (429 and refusals too) carries the headers a browser needs to
		// read it; Guard after the rate limit, so refused cross-origin requests still count toward
		// L-1 (TDD-04 §4.2). The bearer check runs before any handler, so an operation not marked
		// x-auth1-restricted refuses a restricted token (T-28).
		APIMiddleware: []func(http.Handler) http.Handler{
			web.CORS,
			middleware.RateLimit(limits, pw, gen.ServiceRoute(cfg.HTTP.BasePath)),
			web.Guard,
			services.Middleware,
			bearers.Handler,
			idempotent,
		},
		Dev: devRoutes,
	})

	// The keyring pollers and the relay run until the servers have stopped, or until the stop
	// begins: their context derives from ctx. They return only when it ends, so they never stop
	// the servers. g.Wait waits for the relay's sends in flight, before the pool closes.
	pollCtx, stopPolling := context.WithCancel(ctx)
	g, gctx := errgroup.WithContext(pollCtx)
	g.Go(func() error { return keys.fields.Run(gctx) })
	g.Go(func() error { return keys.pepper.Run(gctx) })
	g.Go(func() error { return kr.Run(gctx) })
	g.Go(func() error { return listener.Run(gctx) })
	g.Go(func() error { return deliveries.Run(gctx) })
	if events != nil {
		// The publisher outlives the relay, so the publishes in flight at a stop are confirmed.
		pubCtx, stopPublisher := context.WithCancel(context.WithoutCancel(gctx))
		g.Go(func() error { return publisher.Run(pubCtx) })
		g.Go(func() error {
			defer stopPublisher()
			return events.Run(gctx)
		})
	}
	g.Go(func() error { return scheduler.Run(gctx) })
	g.Go(func() error { return gauges.Run(gctx) })
	if clientKeys != nil {
		g.Go(func() error { return clientKeys.Run(gctx) })
	}
	err = server.Run(ctx, logger, []server.Listener{
		{Name: "http", Listener: listeners[0], Handler: router},
		{Name: "metrics", Listener: listeners[1], Handler: tel.MetricsHandler()},
	}, server.Shutdown{
		Drain:      func() { draining.Store(true) },
		DrainDelay: deps.drainDelay,
		Timeout:    deps.shutdownTimeout,
	})
	stopPolling()
	return errors.Join(err, g.Wait())
}

// bind opens the API and metrics listeners. If one fails, it closes those already open.
func bind(listen func(network, addr string) (net.Listener, error), httpAddr, metricsAddr string) ([]net.Listener, error) {
	var out []net.Listener
	for _, l := range []struct{ key, addr string }{{"http.listen", httpAddr}, {"telemetry.metrics_listen", metricsAddr}} {
		ln, err := listen("tcp", l.addr)
		if err != nil {
			for _, open := range out {
				_ = open.Close()
			}
			return nil, fmt.Errorf("listen on %s %q: %w", l.key, l.addr, err)
		}
		out = append(out, ln)
	}
	return out, nil
}

// newDeliveryRelay builds the delivery relay on db for the adapter (TDD-06 §3.2), with its LISTEN
// connection (§3.3), which holds a connection outside the pool (TDD-08 §8).
func newDeliveryRelay(cfg *config.Config, db *bun.DB, delivery app.MessageDelivery, metrics *telemetry.Metrics,
	tp trace.TracerProvider, logger *slog.Logger,
) (*relay.Deliveries, *postgres.Listener, error) {
	listener, err := postgres.NewListener(cfg.Database, cfg.App.Environment, logger)
	if err != nil {
		return nil, nil, err
	}
	age, err := metrics.Gauge("auth1_outbox_age_seconds")
	if err != nil {
		return nil, nil, err
	}
	parked, err := metrics.Gauge("auth1_outbox_parked")
	if err != nil {
		return nil, nil, err
	}
	smsSent, err := metrics.Counter("auth1_sms_sent_total")
	if err != nil {
		return nil, nil, err
	}
	smsLeft, err := metrics.Gauge("auth1_sms_budget_remaining")
	if err != nil {
		return nil, nil, err
	}
	smsLimit, err := metrics.Gauge("auth1_sms_budget_limit")
	if err != nil {
		return nil, nil, err
	}
	var budget app.SMSBudget
	if n := cfg.RateLimits.SMSBudgetPerHour; n > 0 {
		budget = postgres.NewSMSBudget(db, n)
	}
	uow := postgres.NewUnitOfWork(db, cfg.Database.AcquireTimeout, tp)
	deliveries, err := relay.NewDeliveries(relay.Options{
		Outbox: postgres.NewDeliveryOutbox(db, uow), Delivery: delivery, Wake: listener.Wake("delivery"),
		PollInterval: cfg.Outbox.PollInterval, BatchSize: cfg.Outbox.BatchSize, MaxAttempts: cfg.Outbox.MaxAttempts,
		Logger: logger, Age: age, Parked: parked, SMSSent: smsSent, SMSLeft: smsLeft, SMSLimit: smsLimit, SMSBudget: budget,
	})
	if err != nil {
		return nil, nil, err
	}
	return deliveries, listener, nil
}

// newHasher builds the password hasher from passwords.argon2 (validated: whole KiB, within the
// bounds of TDD-03 §1.3) with its three instruments. It computes the dummy hash, so it takes one
// hash's time.
func newHasher(a config.Argon2, peppers *crypto.WatchedKeyring, metrics *telemetry.Metrics) (*argon2id.Hasher, error) {
	o := argon2id.Options{
		Params: argon2id.Params{
			MemoryKiB:   uint32(a.Memory / config.KiB), //nolint:gosec // at most 1 GiB, validated
			Iterations:  uint32(a.Iterations),          //nolint:gosec // at most 16, validated
			Parallelism: uint8(a.Parallelism),          //nolint:gosec // at most 16, validated
		},
		MaxConcurrent: a.MaxConcurrent, QueueTimeout: a.QueueTimeout, Peppers: peppers,
	}
	var err error
	if o.Duration, err = metrics.Histogram("auth1_hash_duration_seconds"); err != nil {
		return nil, err
	}
	if o.Queue, err = metrics.Histogram("auth1_hash_queue_seconds"); err != nil {
		return nil, err
	}
	if o.Rejected, err = metrics.Counter("auth1_hash_rejected_total"); err != nil {
		return nil, err
	}
	return argon2id.New(o)
}
