/*
©AngelaMos | 2026
slot_test.go

Tests for the reservation of requests, with Redis in a container

Tests:
  The first call may go ahead, the next one learns how long to wait
  A slot is free again after its interval, and each name has its own
  Without a connection to Redis the call fails

Connects to:
  slot.go - the code under test
  testdb.go - starts Redis
*/

package ratelimit_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ratelimit"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestSlot_CanBeReservedOncePerInterval(t *testing.T) {
	rdb := testdb.Redis(t)
	reserve := func(name string, interval time.Duration) time.Duration {
		wait, err := ratelimit.NewSlot(rdb, name).
			Reserve(t.Context(), interval)
		require.NoError(t, err)
		return wait
	}
	require.Zero(t, reserve("a", time.Hour))
	require.InDelta(t,
		time.Hour, reserve("a", time.Hour), float64(time.Minute))
	require.Zero(t, reserve("b", 10*time.Millisecond))
	require.Eventually(t,
		func() bool { return reserve("b", time.Hour) == 0 },
		10*time.Second, 5*time.Millisecond)

	require.NoError(t, rdb.Close())
	_, err := ratelimit.NewSlot(rdb, "a").Reserve(t.Context(), time.Hour)
	require.ErrorContains(t, err, "reserve a")
}
