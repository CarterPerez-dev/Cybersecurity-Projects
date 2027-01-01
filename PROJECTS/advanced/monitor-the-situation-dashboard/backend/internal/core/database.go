/*
AngelaMos | 2026
database.go

Connection pool for Postgres, and transactions

NewDatabase opens the pool with the limits from the configuration and fails if
the database does not answer a ping within five seconds. With a lifetime of 0,
the pool does not close a connection because of its age. When the time of a
request ends in the middle of a transaction, database/sql rolls it back and does
not always say why. InTransaction adds the reason, so that the answer is a 503.

Key exports:
  Database, NewDatabase - The pool, with Ping(), Stats() and Close()
  DBTX - What the repositories need, from the pool or from a transaction
  InTransaction - Runs several statements, all of them or none

Connects to:
  config.go - DatabaseConfig has the URL and the limits
  main.go, create_admin.go - open the pool
  repository.go - takes a DBTX, in notifications and user
  repository.go (alerts, auth) - takes the pool, and runs transactions on it
*/

package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
)

const databasePingTimeout = 5 * time.Second

type Database struct {
	DB *sqlx.DB
}

func NewDatabase(
	ctx context.Context,
	cfg config.DatabaseConfig,
) (*Database, error) {
	db, err := sqlx.Open("pgx", cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	db.SetMaxOpenConns(cfg.MaxOpenConns)
	db.SetMaxIdleConns(cfg.MaxIdleConns)
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	db.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	database := &Database{DB: db}
	if err := database.Ping(ctx); err != nil {
		_ = db.Close() //nolint:errcheck // cleanup on connection failure
		return nil, err
	}

	return database, nil
}

func (d *Database) Close() error {
	if d.DB != nil {
		return d.DB.Close()
	}
	return nil
}

func (d *Database) Ping(ctx context.Context) error {
	pingCtx, cancel := context.WithTimeout(ctx, databasePingTimeout)
	defer cancel()

	if err := d.DB.PingContext(pingCtx); err != nil {
		return fmt.Errorf("database ping failed: %w", err)
	}

	return nil
}

func (d *Database) Stats() sql.DBStats {
	return d.DB.Stats()
}

type DBTX interface {
	sqlx.ExtContext
	sqlx.ExecerContext
	GetContext(ctx context.Context, dest any, query string, args ...any) error
	SelectContext(
		ctx context.Context,
		dest any,
		query string,
		args ...any,
	) error
}

func InTransaction(
	ctx context.Context,
	db *sqlx.DB,
	work func(tx DBTX) error,
) error {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := work(tx); err != nil {
		return errors.Join(err, ctx.Err())
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf(
			"commit transaction: %w", errors.Join(err, ctx.Err()))
	}

	return nil
}
