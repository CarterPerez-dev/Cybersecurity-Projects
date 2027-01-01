/*
©AngelaMos | 2026
database_test.go

Tests for the connection pool and for transactions

Tests:
  The pool has the size of the configuration, and closes the connections that
    are too old or idle for too long. Without a limit for the age it closes none
  A Postgres that accepts a connection and says nothing is an error at the start
  A transaction that ends with the time of its request says that this is why

Connects to:
  database.go - the code under test
  repository.go (alerts, auth) - their tests check what a transaction stores
  testdb.go - starts Postgres in a container
*/

package core_test

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestNewDatabase_ThePoolIsAsConfigured(t *testing.T) {
	cfg := config.DatabaseConfig{
		URL: testdb.PostgresURL(t), MaxOpenConns: 2, MaxIdleConns: 1,
	}
	poolAfterTwoAtOnce := func(cfg config.DatabaseConfig) *core.Database {
		db, err := core.NewDatabase(t.Context(), cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		one, err := db.DB.Conn(t.Context())
		require.NoError(t, err)
		another, err := db.DB.Conn(t.Context())
		require.NoError(t, err)
		require.NoError(t, one.Close())
		require.NoError(t, another.Close())
		return db
	}

	stats := poolAfterTwoAtOnce(cfg).Stats()
	require.Equal(t, 2, stats.MaxOpenConnections)
	require.Equal(t, 1, stats.Idle)
	require.Zero(t, stats.MaxLifetimeClosed, "zero is no limit")

	short := cfg
	short.ConnMaxLifetime = time.Nanosecond
	require.Positive(t, poolAfterTwoAtOnce(short).Stats().MaxLifetimeClosed)

	impatient := cfg
	impatient.ConnMaxIdleTime = time.Nanosecond
	db := poolAfterTwoAtOnce(impatient)
	require.Eventually(t, func() bool {
		return db.Stats().MaxIdleTimeClosed > 0
	}, 20*time.Second, 10*time.Millisecond)
}

func TestNewDatabase_FailsIfPostgresHangs(t *testing.T) {
	hanging, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer hanging.Close()
	patience, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	_, err = core.NewDatabase(patience, config.DatabaseConfig{
		URL: "postgres://" + hanging.Addr().String() + "/x?sslmode=disable",
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, patience.Err(), "it only gave up with the test")
}

func TestInTransaction_SaysThatTheTimeOfTheRequestIsOver(t *testing.T) {
	db := testdb.Connect(t, testdb.PostgresURL(t))
	for name, lastWord := range map[string]func(error) error{
		"at a statement": func(err error) error { return err },
		"at the commit":  func(error) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, timeIsOver := context.WithCancel(t.Context())
			err := core.InTransaction(ctx, db, func(tx core.DBTX) error {
				timeIsOver()
				var err error
				require.Eventually(t, func() bool {
					_, err = tx.ExecContext(t.Context(), `SELECT 1`)
					return errors.Is(err, sql.ErrTxDone)
				}, 10*time.Second, time.Millisecond)
				return lastWord(err)
			})
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}
