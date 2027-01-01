/*
©AngelaMos | 2026
silent_postgres.go

Stands in for a Postgres that takes connections and never answers

Its connections are pipes that nobody reads. So a query waits until its context
ends, which takes no time in a bubble of testing/synctest. It needs no Docker.

Key exports:
  SilentPostgres - The URL of such a database

Connects to:
  database_test.go, main_test.go - check that nobody waits for it for long
*/

package testutil

import (
	"context"
	"net"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

func SilentPostgres(t *testing.T) string {
	t.Helper()
	settings, err := pgx.ParseConfig("postgres://canary@hangs/?sslmode=disable")
	require.NoError(t, err)
	settings.LookupFunc = func(_ context.Context, host string) ([]string, error) {
		return []string{host}, nil
	}
	settings.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		client, _ := net.Pipe()
		return client, nil
	}
	url := stdlib.RegisterConnConfig(settings)
	t.Cleanup(func() { stdlib.UnregisterConnConfig(url) })
	return url
}
