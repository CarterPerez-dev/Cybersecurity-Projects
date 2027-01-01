/*
©AngelaMos | 2026
repo_test.go

Tests for the stored hijacks, with a Postgres in a container

Tests:
  A second report of a hijack updates the row but keeps its enrichment
  KnownHijacks returns the stored IDs, and which of them have an enrichment

Connects to:
  repo.go - the code under test
  testdb.go - starts Postgres
*/

package cfradar_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestRepo_UpsertHijackUpdatesAKnownHijackAndKeepsItsEnrichment(
	t *testing.T,
) {
	db := testdb.New(t)
	repo := cfradar.NewRepo(db)
	ctx := context.Background()

	started := time.Date(2026, 5, 1, 17, 21, 50, 0, time.UTC)
	require.NoError(t, repo.UpsertHijack(ctx, cfradar.HijackRow{
		ID: 7700001,
		Payload: json.RawMessage(
			`{"id": 7700001, "duration": 0, "enrichment": {"isp": "Example"}}`),
	}))
	require.NoError(t, repo.UpsertHijack(ctx, cfradar.HijackRow{
		ID:          7700001,
		DetectedAt:  started,
		StartedAt:   started,
		DurationSec: 600,
		Confidence:  9,
		HijackerASN: 4200000001,
		VictimASNs:  pq.Int64Array{15169, 13335},
		Prefixes:    []string{"203.0.113.0/24"},
		Payload:     json.RawMessage(`{"id": 7700001, "duration": 600}`),
	}))

	stored, err := repo.RecentHijacks(ctx, 10)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	require.True(t, started.Equal(stored[0].DetectedAt))
	require.True(t, started.Equal(stored[0].StartedAt))
	require.EqualValues(t, 600, stored[0].DurationSec)
	require.EqualValues(t, 9, stored[0].Confidence)
	require.EqualValues(t, 4200000001, stored[0].HijackerASN)
	require.Equal(t, pq.Int64Array{15169, 13335}, stored[0].VictimASNs)
	require.JSONEq(t,
		`{"id": 7700001, "duration": 600, "enrichment": {"isp": "Example"}}`,
		string(stored[0].Payload))

	var prefixes pq.StringArray
	require.NoError(t, db.Get(&prefixes,
		`SELECT prefixes::text[] FROM bgp_hijack_events`))
	require.Equal(t, pq.StringArray{"203.0.113.0/24"}, prefixes)
}

func TestRepo_KnownHijacksSaysWhichStoredOnesAreEnriched(t *testing.T) {
	repo := cfradar.NewRepo(testdb.New(t))
	ctx := context.Background()
	for id, payload := range map[int64]string{
		7700001: `{}`,
		7700002: `{"enrichment": {"checked_ip": "203.0.113.0"}}`,
	} {
		require.NoError(t, repo.UpsertHijack(ctx, cfradar.HijackRow{
			ID: id, Payload: json.RawMessage(payload),
		}))
	}

	known, err := repo.KnownHijacks(ctx, []int64{7700001, 7700002, 7700003})
	require.NoError(t, err)
	require.Equal(t, map[int64]bool{7700001: false, 7700002: true}, known)

	none, err := repo.KnownHijacks(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, none)
}
