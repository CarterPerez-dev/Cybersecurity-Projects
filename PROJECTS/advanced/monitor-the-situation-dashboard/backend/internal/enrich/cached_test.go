/*
©AngelaMos | 2026
cached_test.go

Tests for the cache in front of a service, with a Redis in a container

Tests:
  The service is asked once per address, also if it does not know the address
  An error is not remembered, so the next lookup asks again
  The service still answers when Redis is gone, and soon if it hangs
  Every answer is kept for a week

Connects to:
  cached.go - the code under test
  testdb.go, silent_redis.go - start Redis, or stand in for one that hangs
*/

package enrich_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type verdict struct {
	Country string `json:"country"`
}

func TestCached_AsksTheServiceOncePerAddress(t *testing.T) {
	errUnknown, errRefused := errors.New("unknown"), errors.New("refused")
	asked := map[string]int{}
	service := func(_ context.Context, ip string) (verdict, error) {
		asked[ip]++
		switch {
		case ip == "192.0.2.1":
			return verdict{Country: "DE"}, nil
		case ip == "192.0.2.2":
			return verdict{}, errUnknown
		case asked[ip] == 1:
			return verdict{}, errRefused
		}
		return verdict{Country: "FR"}, nil
	}
	rdb := testdb.Redis(t)
	cached := enrich.NewCached(rdb, "test:", service, errUnknown)

	for range 3 {
		v, err := cached.Lookup(t.Context(), "192.0.2.1")
		require.NoError(t, err)
		require.Equal(t, verdict{Country: "DE"}, v)

		_, err = cached.Lookup(t.Context(), "192.0.2.2")
		require.ErrorIs(t, err, errUnknown)
	}
	require.Equal(t, map[string]int{"192.0.2.1": 1, "192.0.2.2": 1}, asked)

	_, err := cached.Lookup(t.Context(), "192.0.2.3")
	require.ErrorIs(t, err, errRefused)
	v, err := cached.Lookup(t.Context(), "192.0.2.3")
	require.NoError(t, err)
	require.Equal(t, verdict{Country: "FR"}, v)

	require.NoError(t, rdb.Close())
	v, err = cached.Lookup(t.Context(), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, verdict{Country: "DE"}, v)
	require.Equal(t, 2, asked["192.0.2.1"])
}

func TestCached_AsksTheServiceSoonIfRedisHangs(t *testing.T) {
	const belowTheTimeoutsOfTheClient = 4 * time.Second
	client, err := core.NewRedis(t.Context(), config.RedisConfig{
		URL: testdb.NewSilentRedis(t, nil).URL,
	})
	require.NoError(t, err)
	defer client.Close()
	cached := enrich.NewCached(client.Client, "test:",
		func(context.Context, string) (verdict, error) {
			return verdict{Country: "DE"}, nil
		}, errors.New("unknown"))

	started := time.Now()
	v, err := cached.Lookup(t.Context(), "192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, verdict{Country: "DE"}, v)
	require.Less(t, time.Since(started), belowTheTimeoutsOfTheClient)
}

func TestCached_KeepsEveryAnswerForAWeek(t *testing.T) {
	const week = 7 * 24 * time.Hour
	errUnknown := errors.New("unknown")
	rdb := testdb.Redis(t)
	cached := enrich.NewCached(rdb, "test:",
		func(_ context.Context, ip string) (verdict, error) {
			if ip == "192.0.2.2" {
				return verdict{}, errUnknown
			}
			return verdict{}, nil
		}, errUnknown)

	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		_, _ = cached.Lookup(t.Context(), ip)
		ttl, err := rdb.TTL(t.Context(), "test:"+ip).Result()
		require.NoError(t, err)
		require.InDelta(t, week, ttl, float64(time.Minute), ip)
	}
}
