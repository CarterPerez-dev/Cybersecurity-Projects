/*
©AngelaMos | 2026
redis_test.go

Test that a Redis that hangs does not hold up its caller

miniredis gets a command for this, FREEZE, that does not answer until the test
is over.

Tests:
  A command returns once the deadline of its context has passed

Connects to:
  redis.go - the code under test
*/

package core_test

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
)

func TestNewRedis_CallsEndWithTheirContext(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	thaw := make(chan struct{})
	t.Cleanup(func() { close(thaw) })
	require.NoError(t, mr.Server().Register(
		"FREEZE",
		func(*server.Peer, string, []string) { <-thaw },
	))
	rdb, err := core.NewRedis(
		context.Background(),
		config.RedisConfig{URL: "redis://" + mr.Addr(), PoolSize: 1},
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, rdb.Close()) })
	ctx, cancel := context.WithTimeout(
		context.Background(),
		50*time.Millisecond,
	)
	defer cancel()
	start := time.Now()

	err = rdb.Client.Do(ctx, "FREEZE").Err()

	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), time.Second,
		"a trigger waits for this answer before it stores the event")
}
