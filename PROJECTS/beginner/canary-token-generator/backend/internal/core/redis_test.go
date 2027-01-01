/*
©AngelaMos | 2026
redis_test.go

Tests that a Redis without an answer does not hold up its callers

The limits are far apart, so that a slow machine changes nothing: a command
waits for a second, and go-redis on its own would wait for five.

Tests:
  The first command gives up after a second, and the next ones do not wait
  The client is used again once Redis answers, whether it hung or was gone
  An error from Redis is an answer, and a caller that gives up proves nothing
  Ping says what is wrong, and the log has it once per outage

Connects to:
  redis.go - the code under test
  testredis.go - has the Redis that hangs
*/

package core_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testredis"
)

const (
	whatGoRedisWaits = 5 * time.Second
	untilItIsBack    = 20 * time.Second
	recheck          = 20 * time.Millisecond
)

func ask(rdb *core.Redis) error {
	return rdb.Client.Set(context.Background(), "key", "value", 0).Err()
}

func TestRedis_ACommandDoesNotWaitForLong(t *testing.T) {
	t.Parallel()
	rdb, server := testredis.Start(t)
	server.Freeze()
	start := time.Now()

	require.ErrorIs(t, ask(rdb), context.DeadlineExceeded)

	require.Less(t, time.Since(start), whatGoRedisWaits)
}

func TestRedis_NobodyWaitsWhileItIsAway(t *testing.T) {
	t.Parallel()
	const requests = 20
	rdb, server := testredis.Start(t)
	server.Freeze()
	require.Error(t, ask(rdb))
	start := time.Now()

	for range requests {
		require.ErrorIs(t, ask(rdb), core.ErrRedisAway)
	}

	require.Less(t, time.Since(start), whatGoRedisWaits)
}

func TestRedis_IsUsedAgainOnceItAnswers(t *testing.T) {
	t.Parallel()
	for name, outage := range map[string]struct {
		begin func(*testredis.Server)
		end   func(*testing.T, *testredis.Server)
	}{
		"after it hung": {
			(*testredis.Server).Freeze,
			func(_ *testing.T, s *testredis.Server) { s.Thaw() },
		},
		"after it was gone": {
			func(s *testredis.Server) { s.Close() },
			func(t *testing.T, s *testredis.Server) {
				require.NoError(t, s.Restart())
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rdb, server := testredis.Start(t)
			outage.begin(server)
			require.Error(t, ask(rdb))
			require.ErrorIs(t, ask(rdb), core.ErrRedisAway)

			outage.end(t, server)

			require.Eventually(t, func() bool {
				return ask(rdb) == nil
			}, untilItIsBack, recheck)
		})
	}
}

func TestRedis_AnErrorIsAnAnswer(t *testing.T) {
	t.Parallel()
	rdb, server := testredis.Start(t)
	_, err := server.Lpush("a list", "x")
	require.NoError(t, err)

	require.ErrorIs(
		t,
		rdb.Client.Get(context.Background(), "missing").Err(),
		redis.Nil,
	)
	require.ErrorContains(
		t,
		rdb.Client.Get(context.Background(), "a list").Err(),
		"WRONGTYPE",
	)

	require.NoError(t, ask(rdb))
}

func TestRedis_ACallerThatGivesUpProvesNothing(t *testing.T) {
	t.Parallel()
	const callers = 20
	rdb, server := testredis.Start(t)
	server.Freeze()
	for range callers {
		hurried, cancel := context.WithTimeout(
			context.Background(), 5*time.Millisecond,
		)
		err := rdb.Client.Get(hurried, "key").Err()
		cancel()
		require.Error(t, err)
		require.NotErrorIs(t, err, core.ErrRedisAway)
	}

	server.Thaw()

	require.NoError(t, ask(rdb))
}

func TestRedis_PingSaysWhatIsWrong(t *testing.T) {
	t.Parallel()
	rdb, server := testredis.Start(t)
	require.NoError(t, rdb.Ping(context.Background()))
	server.Close()

	for range 2 {
		require.ErrorContains(
			t, rdb.Ping(context.Background()), "connection refused",
		)
	}
}

type sharedLog struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *sharedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *sharedLog) count(message string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.text.String(), message)
}

func TestRedis_LogsAnOutageOnce(t *testing.T) {
	log, previous := &sharedLog{}, slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(log, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	rdb, server := testredis.Start(t)
	server.Freeze()
	for range 10 {
		require.Error(t, ask(rdb))
	}
	server.Thaw()
	require.Eventually(t, func() bool {
		return ask(rdb) == nil
	}, untilItIsBack, recheck)

	require.Equal(t, 1, log.count("redis is away"))
	require.Equal(t, 1, log.count("redis answers again"))
}
