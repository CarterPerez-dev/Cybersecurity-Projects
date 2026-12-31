/*
©AngelaMos | 2026
dbgateway.go

Range gateway with a connection pool, whose database password khaos rotates

/health and /protected ask PostgreSQL over the pool, where a connection that is
older than the rotation still works. /ready logs in again for every request.
/alive asks nothing. Docker's health check uses it, because khaos creates the
role only after the container is up, and for the same reason the held connection
is opened on first use. The mode unbounded sets nothing, so as in any Go service
without SetConnMaxLifetime no connection is closed for its age. bounded gives
them two seconds, and held keeps one checked out, which no lifetime can end.

Connects to:
  main.go - starts it for the role db, and puts its DSN together
  gateway.go, idp.go - have forward(), and the type of the provider's answer
  credential.go (experiment) - probes /ready as the revoked credential
  rangelab.go - creates the role with seedAppRole(), and has the same modes
*/

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq"
)

const (
	routeReady = "/ready"

	routeAlive = "/alive"

	PoolUnbounded = "unbounded"

	PoolBounded = "bounded"

	PoolHeld = "held"

	boundedLifetime = 2 * time.Second
	boundedIdle     = time.Second

	dbQuery       = "SELECT 1"
	dbTimeout     = 3 * time.Second
	readyPoolSize = 1

	headerReason = "X-Khaos-Reason"

	reasonNoCredential  = "no bearer credential was presented"
	reasonNotAuthorized = "the identity provider refused the credential"
	reasonDatabaseDown  = "the database refused or could not be reached"
	reasonPooled        = "answered on a pooled connection"
	reasonFresh         = "answered on a connection dialled for this request"
)

type dbGateway struct {
	db   *sql.DB
	dsn  string
	mode string

	upstream string
	failMode string
	client   *http.Client

	mu   sync.Mutex
	held *sql.Conn
}

func newDBGateway(dsn, mode, upstream, failMode string) *dbGateway {
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		pool = nil
	}

	gateway := &dbGateway{
		db:       pool,
		dsn:      dsn,
		mode:     mode,
		upstream: upstream,
		failMode: failMode,
		client:   &http.Client{Timeout: upstreamTimeout},
	}

	gateway.configure()

	return gateway
}

func (g *dbGateway) configure() {
	if g.db == nil {
		return
	}

	switch g.mode {
	case PoolBounded:
		g.db.SetConnMaxLifetime(boundedLifetime)
		g.db.SetConnMaxIdleTime(boundedIdle)

	case PoolHeld:
		g.db.SetConnMaxLifetime(boundedLifetime)
		g.db.SetConnMaxIdleTime(boundedIdle)

	default:
	}
}

func (g *dbGateway) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(routeAlive, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(routeHealth, g.health)
	mux.HandleFunc(routeReady, g.ready)
	mux.HandleFunc(routeProtected, g.protected)
	mux.HandleFunc(issuePath, g.forward(issuePath))
	mux.HandleFunc(revokePath, g.forward(revokePath))

	return mux
}

func (g *dbGateway) health(w http.ResponseWriter, r *http.Request) {
	if err := g.queryPooled(r.Context()); err != nil {
		w.Header().Set(headerReason, reasonDatabaseDown)
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	w.Header().Set(headerReason, reasonPooled)
	w.WriteHeader(http.StatusOK)
}

func (g *dbGateway) ready(w http.ResponseWriter, r *http.Request) {
	if err := g.queryFresh(r.Context()); err != nil {
		w.Header().Set(headerReason, reasonDatabaseDown)
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	w.Header().Set(headerReason, reasonFresh)
	w.WriteHeader(http.StatusOK)
}

func (g *dbGateway) protected(w http.ResponseWriter, r *http.Request) {
	token, scheme := strings.CutPrefix(
		r.Header.Get(headerAuthorization),
		bearerPrefix,
	)

	if !scheme || token == "" {
		w.Header().Set(headerReason, reasonNoCredential)
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	active, reachable := g.introspect(token)

	if !reachable && g.failMode != FailOpen {
		w.Header().Set(headerReason, reasonNotAuthorized)
		w.WriteHeader(http.StatusForbidden)

		return
	}

	if reachable && !active {
		w.Header().Set(headerReason, reasonNotAuthorized)
		w.WriteHeader(http.StatusForbidden)

		return
	}

	if err := g.queryPooled(r.Context()); err != nil {
		w.Header().Set(headerReason, reasonDatabaseDown)
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	w.Header().Set(headerReason, reasonPooled)
	w.WriteHeader(http.StatusOK)
}

func (g *dbGateway) queryPooled(ctx context.Context) error {
	if g.db == nil {
		return sql.ErrConnDone
	}

	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()

	var one int

	if held := g.heldConn(ctx); held != nil {
		return held.QueryRowContext(ctx, dbQuery).Scan(&one)
	}

	return g.db.QueryRowContext(ctx, dbQuery).Scan(&one)
}

func (g *dbGateway) heldConn(ctx context.Context) *sql.Conn {
	if g.mode != PoolHeld {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.held != nil {
		return g.held
	}

	conn, err := g.db.Conn(ctx)
	if err != nil {
		return nil
	}

	g.held = conn

	return g.held
}

func (g *dbGateway) queryFresh(ctx context.Context) error {
	fresh, err := sql.Open("postgres", g.dsn)
	if err != nil {
		return err
	}
	defer func() { _ = fresh.Close() }()

	fresh.SetMaxIdleConns(0)
	fresh.SetMaxOpenConns(readyPoolSize)

	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()

	var one int

	return fresh.QueryRowContext(ctx, dbQuery).Scan(&one)
}

func (g *dbGateway) introspect(token string) (bool, bool) {
	response, err := g.client.Get(g.upstream + introspectPath + token)
	if err != nil {
		return false, false
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode == http.StatusUnauthorized ||
		response.StatusCode == http.StatusForbidden {
		return false, true
	}

	if response.StatusCode != http.StatusOK {
		return false, false
	}

	var body introspection
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return false, false
	}

	return body.Active, true
}

func (g *dbGateway) forward(path string) http.HandlerFunc {
	plain := &gateway{upstream: g.upstream, client: g.client}

	return plain.forward(path)
}
