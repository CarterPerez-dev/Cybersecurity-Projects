// ©AngelaMos | 2026
// repo_test.go

package state_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/state"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestRepo_RecordSuccessThenError(t *testing.T) {
	repo := state.NewRepo(testdb.New(t))
	ctx := context.Background()

	repo.RecordSuccess(ctx, "dshield", 12)

	rows, err := repo.All(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "dshield", rows[0].Name)
	require.Equal(t, state.StateHealthy, rows[0].State)
	require.Empty(t, rows[0].LastError)
	require.EqualValues(t, 12, rows[0].LastEventCount)
	require.WithinDuration(t, time.Now(), *rows[0].LastSuccessAt, 5*time.Second)

	repo.RecordError(ctx, "dshield", "upstream 503")

	rows, err = repo.All(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, state.StateDegraded, rows[0].State)
	require.Equal(t, "upstream 503", rows[0].LastError)
	require.NotNil(t, rows[0].LastSuccessAt)
	require.WithinDuration(t, time.Now(), *rows[0].LastErrorAt, 5*time.Second)
}

func TestRepo_SuccessAccumulatesCount(t *testing.T) {
	repo := state.NewRepo(testdb.New(t))
	ctx := context.Background()

	repo.RecordSuccess(ctx, "kev", 3)
	repo.RecordSuccess(ctx, "kev", 5)

	rows, err := repo.All(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.EqualValues(t, 8, rows[0].LastEventCount)
}

func TestRepo_AllReturnsRowsSorted(t *testing.T) {
	repo := state.NewRepo(testdb.New(t))
	ctx := context.Background()

	repo.RecordSuccess(ctx, "ransomware", 1)
	repo.RecordSuccess(ctx, "cve", 1)
	repo.RecordError(ctx, "kev", "upstream 503")

	rows, err := repo.All(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.Equal(t, "cve", rows[0].Name)
	require.Equal(t, "kev", rows[1].Name)
	require.Equal(t, "ransomware", rows[2].Name)
}
