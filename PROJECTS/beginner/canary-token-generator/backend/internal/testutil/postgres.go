/*
©AngelaMos | 2026
postgres.go

Starts a Postgres container for a test and removes it afterwards

NewTestDB returns a database with all migrations. It waits until Postgres has
said twice that it is ready, because the image starts it once to set it up and
then again. It needs Docker, so every file that calls it has the build tag
integration.

Docker gives a container one port for IPv4 and another one for IPv6, and the
library returns the first of them. On IPv6 the same number can belong to the
container of another test, so localhost would lead to the wrong database.

Connects to:
  migrations.go - RunMigrations() creates the tables
  integration_test.go (canary), repository_test.go (event) - two of its callers
*/

package testutil

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
)

func NewTestDB(t *testing.T) *sql.DB {
	t.Helper()

	ctx := context.Background()

	pgContainer, err := tcpostgres.Run(ctx, "postgres:18-alpine",
		tcpostgres.WithDatabase("canary_test"),
		tcpostgres.WithUsername("test"),
		tcpostgres.WithPassword("test"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err)

	t.Cleanup(func() {
		if termErr := pgContainer.Terminate(
			context.Background(),
		); termErr != nil {
			t.Logf("postgres container terminate: %v", termErr)
		}
	})

	connStr, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)

	db, err := sql.Open("pgx", overIPv4(connStr))
	require.NoError(t, err)

	t.Cleanup(func() {
		if closeErr := db.Close(); closeErr != nil {
			t.Logf("db close: %v", closeErr)
		}
	})

	require.NoError(t, db.Ping())
	require.NoError(t, core.RunMigrations(db))

	return db
}

func overIPv4(connStr string) string {
	return strings.Replace(connStr, "@localhost:", "@127.0.0.1:", 1)
}
