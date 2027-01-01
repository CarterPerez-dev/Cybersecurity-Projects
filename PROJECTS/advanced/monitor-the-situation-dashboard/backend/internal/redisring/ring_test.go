/*
©AngelaMos | 2026
ring_test.go

Tests for the series in Redis, which runs in a container

Tests:
  Recent returns as many payloads as it is asked for, the newest first
  Push deletes payloads that are older than the retention
  Range returns what lies between two times, both included, the oldest first

Connects to:
  ring.go - the code under test
*/

package redisring_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/redisring"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestRing_PushAndRecentRoundtrips(t *testing.T) {
	c := testdb.Redis(t)
	r := redisring.New(c, redisring.Config{Retention: 24 * time.Hour})
	ctx := context.Background()

	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		ts := now.Add(-time.Duration(i) * time.Minute)
		require.NoError(
			t,
			r.Push(
				ctx,
				"test:key",
				ts.UnixMilli(),
				[]byte(fmt.Sprintf(`{"i":%d}`, i)),
			),
		)
	}

	got, err := r.Recent(ctx, "test:key", 3)
	require.NoError(t, err)
	require.Equal(t, []string{`{"i":0}`, `{"i":1}`, `{"i":2}`}, texts(got))
}

func texts(payloads [][]byte) []string {
	out := []string{}
	for _, payload := range payloads {
		out = append(out, string(payload))
	}
	return out
}

func TestRing_RetentionPrunesOldEntries(t *testing.T) {
	c := testdb.Redis(t)
	r := redisring.New(c, redisring.Config{Retention: 1 * time.Hour})
	ctx := context.Background()

	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		old := now.Add(-2 * time.Hour).Add(-time.Duration(i) * time.Minute)
		require.NoError(
			t,
			r.Push(
				ctx,
				"test:key",
				old.UnixMilli(),
				[]byte(fmt.Sprintf(`old-%d`, i)),
			),
		)
	}
	require.NoError(t, r.Push(ctx, "test:key", now.UnixMilli(), []byte("now")))

	got, err := r.Recent(ctx, "test:key", 100)
	require.NoError(t, err)
	require.Equal(t, []string{"now"}, texts(got))
}

func TestRing_RangeReturnsItemsWithinScoreWindow(t *testing.T) {
	c := testdb.Redis(t)
	r := redisring.New(c, redisring.Config{Retention: 24 * time.Hour})
	ctx := context.Background()

	now := time.Now().UTC()
	for i := 0; i < 10; i++ {
		ts := now.Add(-time.Duration(i) * time.Minute)
		require.NoError(
			t,
			r.Push(
				ctx,
				"test:key",
				ts.UnixMilli(),
				[]byte(fmt.Sprintf("i=%d", i)),
			),
		)
	}

	from := now.Add(-3 * time.Minute).UnixMilli()
	to := now.UnixMilli()
	got, err := r.Range(ctx, "test:key", from, to)
	require.NoError(t, err)
	require.Equal(t, []string{"i=3", "i=2", "i=1", "i=0"}, texts(got))
}
