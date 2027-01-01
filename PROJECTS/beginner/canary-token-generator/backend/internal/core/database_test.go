/*
©AngelaMos | 2026
database_test.go

Tests for the connection pool, and for telling an outage from a refusal

Tests:
  A Postgres that hangs holds up neither the start nor a ping for longer than
    five seconds
  What is wrong with Postgres itself, or with the way to it, can work later
  What Postgres or its driver refuses ends the same the next time

Connects to:
  database.go - the code under test
  silent_postgres.go - is the Postgres that hangs
*/

package core_test

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testutil"
)

const longestPing = 5 * time.Second

func TestDatabase_APostgresThatHangsIsGivenUpOn(t *testing.T) {
	url := testutil.SilentPostgres(t)
	for name, ask := range map[string]func() error{
		"at the start": func() error {
			_, err := core.NewDatabase(
				context.Background(), config.DatabaseConfig{URL: url},
			)
			return err
		},
		"by a ping": func() error {
			db := core.Database{DB: sqlx.MustOpen("pgx", url)}
			return errors.Join(db.Ping(context.Background()), db.Close())
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()

				require.ErrorIs(t, ask(), context.DeadlineExceeded)

				require.Equal(t, longestPing, time.Since(start))
			})
		})
	}
}

func TestCanWorkLater_TellsAnOutageFromARefusal(t *testing.T) {
	t.Parallel()
	answer := func(code string) error { return &pgconn.PgError{Code: code} }
	_, tooBigForTheDriver := pgtype.NewMap().Encode(
		pgtype.Int4OID, pgtype.BinaryFormatCode, int64(math.MaxInt64), nil,
	)
	require.ErrorContains(t, tooBigForTheDriver, "maximum value for int4")
	for _, tc := range []struct {
		name  string
		err   error
		later bool
	}{
		{"no answer in time", context.DeadlineExceeded, true},
		{"the backend shuts down", context.Canceled, true},
		{"nobody listens", &pgconn.ConnectError{}, true},
		{"the connection was reset", &net.OpError{Op: "read"}, true},
		{"the connection ended", io.ErrUnexpectedEOF, true},
		{"the connection is closed", pgconn.ErrConnClosed, true},
		{"all connections are dead", driver.ErrBadConn, true},
		{"a proxy lost the server", answer("08006"), true},
		{"it is read-only", answer("25006"), true},
		{"two writes blocked each other", answer("40P01"), true},
		{"the disk is full", answer("53100"), true},
		{"a lock is held", answer("55P03"), true},
		{"it shuts down", answer("57P01"), true},
		{"it starts up", answer("57P03"), true},
		{"the disk fails", answer("58030"), true},
		{"an index is damaged", answer("XX002"), true},

		{"it worked", nil, false},
		{"the driver cannot send the value", tooBigForTheDriver, false},
		{"the value cannot be stored", answer("22021"), false},
		{"the token is gone", answer("23503"), false},
		{"the table is missing", answer("42P01"), false},
		{"the row is too long for an index", answer("54000"), false},
		{"there is no such row", errors.New("event not found"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.err
			if err != nil {
				err = fmt.Errorf("insert event: %w", err)
			}
			require.Equal(t, tc.later, core.CanWorkLater(err))
		})
	}
}
