/*
©AngelaMos | 2026
silent_postgres.go

Stands in for a Postgres that hangs, without a container

Its connections are pipes that nobody reads. So a query waits until its context
ends, which takes no time in a synctest bubble.

Key exports:
  NewSilentPostgres - A database that never answers

Connects to:
  deadline_test.go (middleware), repo_test.go (state) - check that nobody waits
    for it without a limit
*/

package testdb

import (
	"context"
	"net"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"
)

func NewSilentPostgres(t *testing.T) *sqlx.DB {
	t.Helper()
	settings, err := pgx.ParseConfig(
		"postgres://127.0.0.1/" + account + "?sslmode=disable")
	require.NoError(t, err)
	settings.DialFunc = func(
		context.Context, string, string,
	) (net.Conn, error) {
		client, _ := net.Pipe()
		return client, nil
	}
	db := sqlx.NewDb(stdlib.OpenDB(*settings), "pgx")
	t.Cleanup(func() { _ = db.Close() })
	return db
}
