// ©AngelaMos | 2026
// repo_test.go

package ransomware_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestRepo_UpsertIsIdempotent(t *testing.T) {
	repo := ransomware.NewRepo(testdb.New(t))
	ctx := context.Background()

	row := ransomware.Row{
		ID:           "id-1",
		PostTitle:    "Acme Corp",
		GroupName:    "lockbit",
		DiscoveredAt: time.Now().UTC(),
		Country:      "US",
		Sector:       "Healthcare",
		Payload:      json.RawMessage(`{}`),
	}
	require.NoError(t, repo.Upsert(ctx, row))
	require.NoError(t, repo.Upsert(ctx, row))

	known, err := repo.KnownIDs(ctx, []string{"id-1", "id-2"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"id-1": true}, known)
}

func TestRepo_KnownIDsHandlesEmptySlice(t *testing.T) {
	repo := ransomware.NewRepo(testdb.New(t))

	out, err := repo.KnownIDs(context.Background(), nil)
	require.NoError(t, err)
	require.Empty(t, out)
}
