// ©AngelaMos | 2026
// testdb.go

package testdb

import (
	"context"
	"log/slog"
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
	redisImage    = "redis:7-alpine"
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
	return url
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
	return url
}
