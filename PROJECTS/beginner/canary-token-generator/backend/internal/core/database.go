/*
©AngelaMos | 2026
database.go

Connection pool for Postgres, with the pgx driver and sqlx on top

NewDatabase fails unless Postgres answers a ping within five seconds. No other
query has a limit here, so everybody who asks has to bring one along in the
context. A connection can live up to a seventh longer than conn_max_lifetime
says, by a random time that is drawn once at the start.

CanWorkLater knows an outage by what one can cause: a connection that fails, a
time limit that is over, and the codes with which Postgres reports trouble of its
own. Every other error is final and would come back each time, also one from the
driver, which looks at the values before it asks Postgres.

Key exports:
  Database, NewDatabase - The pool, and what opens it
  CanWorkLater - Whether an error comes from an outage, or is final

Connects to:
  main.go (canary) - opens it for the migrations and the repositories
  handler.go (health) - calls Ping() for /readyz
  deadline.go - brings the limit for the API
  handler.go (token), handler.go (admin) - answer an outage with a 503
  spool.go - repeats what can work later
  config.go - DatabaseConfig has the URL and the limits
*/

package core

import (
	"context"
	crand "crypto/rand"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
)

const (
	databasePingTimeout = 5 * time.Second
	lifetimeSpread      = 7

	sqlStateConnectionException  = "08"
	sqlStateTransactionState     = "25"
	sqlStateTransactionRollback  = "40"
	sqlStateNoResources          = "53"
	sqlStateObjectInUse          = "55"
	sqlStateOperatorIntervention = "57"
	sqlStateSystemError          = "58"
	sqlStateInternalError        = "XX"
)

var (
	outages = []string{
		sqlStateConnectionException,
		sqlStateTransactionState,
		sqlStateTransactionRollback,
		sqlStateNoResources,
		sqlStateObjectInUse,
		sqlStateOperatorIntervention,
		sqlStateSystemError,
		sqlStateInternalError,
	}
	interruptions = []error{
		context.Canceled,
		driver.ErrBadConn,
		io.ErrUnexpectedEOF,
		pgconn.ErrConnClosed,
	}
)

type Database struct {
	DB *sqlx.DB
}

func (d *Database) SQLDB() *sql.DB {
	return d.DB.DB
}

func NewDatabase(
	ctx context.Context,
	cfg config.DatabaseConfig,
) (*Database, error) {
	connections, err := sqlx.Open("pgx", cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	connections.SetMaxOpenConns(cfg.MaxOpenConns)
	connections.SetMaxIdleConns(cfg.MaxIdleConns)
	connections.SetConnMaxLifetime(jitteredDuration(cfg.ConnMaxLifetime))
	connections.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	db := &Database{DB: connections}
	if err := db.Ping(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

func (d *Database) Close() error {
	return d.DB.Close()
}

func (d *Database) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, databasePingTimeout)
	defer cancel()
	if err := d.DB.PingContext(ctx); err != nil {
		return fmt.Errorf("database ping failed: %w", err)
	}
	return nil
}

func CanWorkLater(err error) bool {
	var (
		noConnection *pgconn.ConnectError
		broken       net.Error
		answer       *pgconn.PgError
	)
	switch {
	case errors.As(err, &noConnection), errors.As(err, &broken):
		return true
	case errors.As(err, &answer):
		return slices.ContainsFunc(outages, func(class string) bool {
			return strings.HasPrefix(answer.Code, class)
		})
	default:
		return slices.ContainsFunc(interruptions, func(cause error) bool {
			return errors.Is(err, cause)
		})
	}
}

func jitteredDuration(base time.Duration) time.Duration {
	maxJitter := int64(base / lifetimeSpread)
	if maxJitter <= 0 {
		return base
	}
	jitter, err := crand.Int(crand.Reader, big.NewInt(maxJitter))
	if err != nil {
		return base
	}
	return base + time.Duration(jitter.Int64())
}
