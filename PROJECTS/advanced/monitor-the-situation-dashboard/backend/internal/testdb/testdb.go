/*
©AngelaMos | 2026
testdb.go

Starts Postgres and Redis in containers for the tests of the backend

New, PostgresURL, Redis and RedisURL each start a container of their own and
remove it after the test, so no two tests share data. Without Docker the tests
that call them fail.

Docker gives a container one port for IPv4 and another one for IPv6, and the
library returns the first of them. On IPv6 the same number can belong to the
container of another test, so localhost would lead to the wrong one.

Key exports:
  New - Database with all migrations applied
  PostgresURL, Connect - Empty database, and a connection to one
  Redis, RedisURL - Client of an empty Redis, or its address

Connects to:
  migrations.go - RunMigrations() creates the tables
*/

package testdb

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

const (
	postgresImage = "postgres:18-alpine"
	redisImage    = "redis:8-alpine"
	account       = "monitor"
	startTimeout  = 90 * time.Second
)

func New(t *testing.T) *sqlx.DB {
	t.Helper()
	db := Connect(t, PostgresURL(t))
	require.NoError(t, core.RunMigrations(
		context.Background(),
		db.DB,
		slog.New(slog.DiscardHandler),
	))
	return db
}

func Connect(t *testing.T, url string) *sqlx.DB {
	t.Helper()
	db, err := sqlx.ConnectContext(context.Background(), "pgx", url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func PostgresURL(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()

	pg, err := postgres.Run(ctx, postgresImage,
		postgres.WithDatabase(account),
		postgres.WithUsername(account),
		postgres.WithPassword(account),
		postgres.BasicWaitStrategies(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pg.Terminate(context.Background()) })

	url, err := pg.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	return overIPv4(url)
}

func Redis(t *testing.T) *redis.Client {
	t.Helper()
	opts, err := redis.ParseURL(RedisURL(t))
	require.NoError(t, err)
	rdb := redis.NewClient(opts)
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func RedisURL(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()

	c, err := tcredis.Run(ctx, redisImage)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })

	url, err := c.ConnectionString(ctx)
	require.NoError(t, err)
	return overIPv4(url)
}

func overIPv4(url string) string {
	return strings.Replace(url, "localhost", "127.0.0.1", 1)
}
