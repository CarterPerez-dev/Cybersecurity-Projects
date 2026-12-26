// ©AngelaMos | 2026
// redis_test.go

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

func TestNewRedis_ACommandEndsWithItsContext(t *testing.T) {
	client, err := core.NewRedis(t.Context(),
		config.RedisConfig{URL: testdb.RedisURL(t)})
	require.NoError(t, err)
	defer client.Close()
	rdb := client.Client
	require.NoError(t,
		rdb.Do(t.Context(), "CLIENT", "PAUSE", 60_000, "WRITE").Err())
	defer rdb.Do(t.Context(), "CLIENT", "UNPAUSE")

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	err = rdb.Set(ctx, "key", "value", 0).Err()

	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(started), 3*time.Second)
}
