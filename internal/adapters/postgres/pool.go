package postgres

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"go.opentelemetry.io/otel/metric"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
)

// How long a pooled connection may stay idle, and live in all.
const (
	MaxConnIdleTime = 5 * time.Minute
	MaxConnLifetime = 30 * time.Minute
)

// dialTimeout bounds one attempt to connect when the DSN sets no connect_timeout. The pool goes on
// connecting after the request that asked for it has given up, and the attempt holds one of
// max_conns meanwhile: pgxpool's own bound, 2 minutes, would keep every request out for as long
// after an outage that swallows packets.
const dialTimeout = 5 * time.Second

// closeWait bounds how long closing the pool waits for connections still in use.
const closeWait = 5 * time.Second

// Option changes what Open builds.
type Option func(*boundedConnector)

// WithWait records in h how long each statement outside a transaction, and each transaction, waited for
// its connection (auth1_db_pool_wait_seconds, TDD-08 §5.2): the time to open one is part of it, and so
// is a wait that ended at the acquire timeout. One that the caller's context ended is left out.
func WithWait(h metric.Float64Histogram) Option {
	return func(c *boundedConnector) { c.wait = h }
}

// Open builds the connection pool from the DSN in cfg.DSNFile. It does not connect, so it
// succeeds while PostgreSQL is down. Outside development it refuses a DSN that allows a
// connection without TLS or to a server it does not verify. Errors name the file, never its contents.
//
// The pool is pgx's, under database/sql: a statement outside a transaction waits for a connection as
// a transaction does, at most cfg.AcquireTimeout (0: without a bound), then fails with UNAVAILABLE
// (R-5, TDD-07 §7). database/sql alone would wait as long as the caller's context lasts. An attempt
// to connect ends after the DSN's connect_timeout, by default dialTimeout.
func Open(cfg config.Database, env config.Environment, opts ...Option) (*bun.DB, error) {
	pc, err := poolConfig(cfg, env)
	if err != nil {
		return nil, err
	}
	pc.MaxConns = int32(min(max(1, cfg.MaxConns), math.MaxInt32)) //nolint:gosec // bounded
	pc.MinConns, pc.MinIdleConns = 0, 0
	if pc.ConnConfig.ConnectTimeout <= 0 {
		pc.ConnConfig.ConnectTimeout = dialTimeout
	}
	pc.MaxConnIdleTime, pc.MaxConnLifetime = MaxConnIdleTime, MaxConnLifetime
	pool, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		return nil, fmt.Errorf("database.dsn_file %s: cannot build the pool", cfg.DSNFile.Path())
	}
	connector := boundedConnector{Connector: stdlib.GetPoolConnector(pool), pool: pool, timeout: cfg.AcquireTimeout}
	for _, o := range opts {
		o(&connector)
	}
	sqldb := sql.OpenDB(connector)
	sqldb.SetMaxIdleConns(0) // the idle connections are the pool's
	return bun.NewDB(sqldb, pgdialect.New()), nil
}

// boundedConnector takes connections from pool, waiting at most timeout. database/sql closes it with
// the DB, as an io.Closer.
type boundedConnector struct {
	driver.Connector
	pool    *pgxpool.Pool
	timeout time.Duration
	wait    metric.Float64Histogram // nil for none
}

// Connect implements driver.Connector. When the timeout ends the wait, and not ctx, the error is
// app.ErrStoreUnavailable (UNAVAILABLE).
func (c boundedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	start := time.Now()
	conn, err := c.acquire(ctx)
	if c.wait != nil && (err == nil || errors.Is(err, app.ErrStoreUnavailable)) {
		c.wait.Record(ctx, time.Since(start).Seconds())
	}
	return conn, err
}

func (c boundedConnector) acquire(ctx context.Context) (driver.Conn, error) {
	if c.timeout <= 0 {
		return c.Connector.Connect(ctx)
	}
	actx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := c.Connector.Connect(actx)
	if err != nil && ctx.Err() == nil && actx.Err() != nil {
		return nil, fmt.Errorf("no connection within %s: %w: %w", c.timeout, app.ErrStoreUnavailable, err)
	}
	return conn, err
}

// Close closes the pool. pgxpool waits for every connection to come back; Close gives up waiting
// after closeWait, and the connections then end as they are given back.
func (c boundedConnector) Close() error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.pool.Close()
	}()
	select {
	case <-done:
	case <-time.After(closeWait):
	}
	return nil
}

// OpenProbe builds the readiness probe's pool of one connection from the same DSN, with the same
// checks as Open. Being apart from the request pool, it reports whether PostgreSQL answers even
// when every request connection is busy. It does not connect.
func OpenProbe(cfg config.Database, env config.Environment) (*sql.DB, error) {
	pc, err := connConfig(cfg, env)
	if err != nil {
		return nil, err
	}
	sqldb := sql.OpenDB(stdlib.GetConnector(*pc))
	sqldb.SetMaxOpenConns(1)
	sqldb.SetMaxIdleConns(1)
	sqldb.SetConnMaxLifetime(MaxConnLifetime)
	return sqldb, nil
}

// connConfig is poolConfig for one connection outside the pool.
func connConfig(cfg config.Database, env config.Environment) (*pgx.ConnConfig, error) {
	pc, err := poolConfig(cfg, env)
	if err != nil {
		return nil, err
	}
	return pc.ConnConfig, nil
}

// poolConfig reads and parses the DSN in cfg.DSNFile and applies the TLS rule.
func poolConfig(cfg config.Database, env config.Environment) (*pgxpool.Config, error) {
	path := cfg.DSNFile.Path()
	raw, err := os.ReadFile(path) //nolint:gosec // the path comes from the operator's configuration
	if err != nil {
		return nil, fmt.Errorf("read database.dsn_file: %w", err)
	}
	dsn := string(bytes.TrimSpace(raw))
	if dsn == "" {
		return nil, fmt.Errorf("database.dsn_file %s is empty", path)
	}
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		// pgx's message quotes the DSN, so the cause is left out.
		return nil, fmt.Errorf("database.dsn_file %s: invalid DSN", path)
	}
	if env != config.EnvDevelopment && !verified(pc.ConnConfig) {
		return nil, fmt.Errorf("database.dsn_file %s: sslmode must be verify-full or verify-ca outside development", path)
	}
	return pc, nil
}

// verified reports whether every connection attempt the config allows uses TLS and verifies the
// server's certificate. sslmode disable has no TLS config; allow and prefer (pgx's default) have a
// fallback without one; require verifies nothing, unless the DSN has an sslrootcert.
func verified(pc *pgx.ConnConfig) bool {
	verifies := func(c *tls.Config) bool {
		// For verify-ca pgx turns off Go's check, which includes the host's name, and sets its own.
		return c != nil && (!c.InsecureSkipVerify || c.VerifyPeerCertificate != nil)
	}
	return verifies(pc.TLSConfig) && !slices.ContainsFunc(pc.Fallbacks, func(f *pgconn.FallbackConfig) bool {
		return !verifies(f.TLSConfig)
	})
}

// Ping returns the readiness check: a ping of probe, from OpenProbe, bounded by timeout.
func Ping(probe *sql.DB, timeout time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return probe.PingContext(ctx)
	}
}
