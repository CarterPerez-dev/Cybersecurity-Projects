/*
©AngelaMos | 2026
repo_test.go

Tests for the stored victims, with a Postgres in a container

Tests:
  A victim that is stored twice is there only once
  No IDs and an empty table give empty results and no error

Connects to:
  repo.go - the code under test
  collector_test.go - has victim()
  testdb.go - starts Postgres
*/

package ransomware_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestRepo_UpsertIsIdempotent(t *testing.T) {
	repo := ransomware.NewRepo(testdb.New(t))
	ctx := context.Background()

	acme := victim("Acme Corp", time.Now().UTC())
	require.NoError(t, repo.Upsert(ctx, acme))
	require.NoError(t, repo.Upsert(ctx, acme))

	known, err := repo.KnownIDs(ctx, []string{acme.ID(), "id-2"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{acme.ID(): true}, known)
	stored, err := repo.Recent(ctx, 10)
	require.NoError(t, err)
	require.Len(t, stored, 1)
}

func TestRepo_HandlesNoVictims(t *testing.T) {
	repo := ransomware.NewRepo(testdb.New(t))

	known, err := repo.KnownIDs(context.Background(), nil)
	require.NoError(t, err)
	require.Empty(t, known)
	stored, err := repo.Recent(context.Background(), 10)
	require.NoError(t, err)
	require.Equal(t, []ransomware.Victim{}, stored)
}
