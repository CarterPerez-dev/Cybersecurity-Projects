/*
©AngelaMos | 2026
repo_test.go

Tests for the stored earthquakes, with a Postgres in a container

Tests:
  A revision replaces the row, but only another magnitude counts as a change
  RecentByTime lists the latest quakes first

Connects to:
  repo.go - the code under test
  testdb.go - starts Postgres
*/

package usgs_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestRepo_UpsertOverwritesRevisions(t *testing.T) {
	repo := usgs.NewRepo(testdb.New(t))
	ctx := context.Background()

	row := usgs.Row{
		ID:         "us6000abcd",
		OccurredAt: time.Now().UTC().Add(-time.Hour),
		Mag:        5.5,
		Place:      "100 km SW of test",
		GeomLon:    -130.5,
		GeomLat:    49.2,
		DepthKm:    10.0,
		Payload:    json.RawMessage(`{"properties": {"mag": 5.5}}`),
	}
	changed, err := repo.Upsert(ctx, row)
	require.NoError(t, err)
	require.True(t, changed)

	row.Place = "90 km SW of test"
	changed, err = repo.Upsert(ctx, row)
	require.NoError(t, err)
	require.False(t, changed)

	row.Mag = 5.8
	row.Payload = json.RawMessage(`{"properties": {"mag": 5.8}}`)
	changed, err = repo.Upsert(ctx, row)
	require.NoError(t, err)
	require.True(t, changed)

	got, err := repo.RecentByTime(ctx, 5)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.InDelta(t, 5.8, got[0].Mag, 0.0001)
	require.Equal(t, "90 km SW of test", got[0].Place)
}

func TestRepo_RecentByTimeListsTheLatestQuakesFirst(t *testing.T) {
	repo := usgs.NewRepo(testdb.New(t))
	ctx := context.Background()

	for id, age := range map[string]time.Duration{
		"yesterday": 24 * time.Hour, "now": 0, "earlier": time.Hour,
		"last week": 7 * 24 * time.Hour,
	} {
		_, err := repo.Upsert(ctx, usgs.Row{
			ID:         id,
			OccurredAt: time.Now().UTC().Add(-age),
			Payload:    json.RawMessage(`{}`),
		})
		require.NoError(t, err)
	}

	got, err := repo.RecentByTime(ctx, 3)
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, "now", got[0].ID)
	require.Equal(t, "earlier", got[1].ID)
	require.Equal(t, "yesterday", got[2].ID)
}
