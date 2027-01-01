/*
©AngelaMos | 2026
redis_test.go

Tests for the client, also for a Redis that takes commands and does not answer

Tests:
  The pool has the size of the configuration
  A command ends at the deadline of its context
  A ping gives up after about a second

Connects to:
  redis.go - the code under test
  silent_redis.go - is the Redis that hangs
*/

package core_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const belowTheTimeoutsOfTheClient = 4 * time.Second

func connect(t *testing.T, server *testdb.SilentRedis) *core.Redis {
	t.Helper()
	client, err := core.NewRedis(t.Context(), config.RedisConfig{
		URL: server.URL, PoolSize: 3, MinIdleConns: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestNewRedis_ThePoolIsAsConfigured(t *testing.T) {
	pool := connect(t, testdb.NewSilentRedis(t, nil)).Client.Options()
	require.Equal(t, 3, pool.PoolSize)
	require.Equal(t, 1, pool.MinIdleConns)
}

func TestNewRedis_ACommandEndsAtTheDeadlineOfItsContext(t *testing.T) {
	client := connect(t, testdb.NewSilentRedis(t, nil))
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := client.Client.Set(ctx, "key", "value", 0).Err()

	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(started), belowTheTimeoutsOfTheClient)
}

func TestRedis_APingGivesUpSoon(t *testing.T) {
	server := testdb.NewSilentRedis(t, nil)
	client := connect(t, server)
	require.NoError(t, client.Ping(t.Context()))

	server.FallSilent()
	started := time.Now()
	require.ErrorIs(t, client.Ping(t.Context()), context.DeadlineExceeded)
	require.Less(t, time.Since(started), belowTheTimeoutsOfTheClient)
}
