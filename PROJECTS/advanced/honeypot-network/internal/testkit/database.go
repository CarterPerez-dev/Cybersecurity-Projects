/*
©AngelaMos | 2026
database.go

Throwaway PostgreSQL databases for tests

Tests that need one are skipped unless HIVE_TEST_DATABASE_URL is set. It
has to point to a server where databases may be created, which
`just test-db` provides.
*/

package testkit

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/migrations"
)

const databaseEnv = "HIVE_TEST_DATABASE_URL"

func EmptyDatabase(t *testing.T) string {
	t.Helper()

	server := os.Getenv(databaseEnv)
	if server == "" {
		t.Skip("needs PostgreSQL, run `just test-db`")
	}

	ctx := context.Background()
	admin, err := pgx.Connect(ctx, server)
	require.NoError(t, err)

	name := fmt.Sprintf("hive_test_%d", time.Now().UnixNano())
	_, err = admin.Exec(ctx, "CREATE DATABASE "+name)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		_ = admin.Close(ctx)
	})

	dsn, err := url.Parse(server)
	require.NoError(t, err)
	dsn.Path = "/" + name
	return dsn.String()
}

func Database(t *testing.T) string {
	t.Helper()

	dsn := EmptyDatabase(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	provider, err := migrations.NewProvider(db)
	require.NoError(t, err)
	_, err = provider.Up(context.Background())
	require.NoError(t, err)
	return dsn
}
