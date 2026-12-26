// ©AngelaMos | 2026
// repo_test.go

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

func TestRepo_UpsertOutageUpdatesAKnownOutage(t *testing.T) {
	repo := cfradar.NewRepo(testdb.New(t))
	ctx := context.Background()

	started := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	ended := started.Add(time.Hour)
	row := cfradar.OutageRow{
		ID:        "out-1",
		StartedAt: started,
		Payload:   json.RawMessage(`{"id":"out-1"}`),
	}
	require.NoError(t, repo.UpsertOutage(ctx, row))

	row.EndedAt = &ended
	row.Locations = pq.StringArray{"DE", "AT"}
	row.ASNs = pq.Int64Array{4200000001}
	row.Cause = "CABLE_CUT"
	row.OutageType = "REGIONAL"
	row.Payload = json.RawMessage(`{"id": "out-1", "reason": "CABLE_CUT"}`)
	require.NoError(t, repo.UpsertOutage(ctx, row))

	stored, err := repo.RecentOutages(ctx, 10)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	require.True(t, ended.Equal(*stored[0].EndedAt))
	require.Equal(t, row.Locations, stored[0].Locations)
	require.Equal(t, row.ASNs, stored[0].ASNs)
	require.Equal(t, "CABLE_CUT", stored[0].Cause)
	require.Equal(t, "REGIONAL", stored[0].OutageType)
	require.JSONEq(t, string(row.Payload), string(stored[0].Payload))
}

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

func TestRepo_KnownReturnsOnlyStoredOnes(t *testing.T) {
	repo := cfradar.NewRepo(testdb.New(t))
	ctx := context.Background()

	now := time.Now().UTC()
	for id, end := range map[string]*time.Time{"active": nil, "over": &now} {
		require.NoError(t, repo.UpsertOutage(ctx, cfradar.OutageRow{
			ID: id, StartedAt: now, EndedAt: end,
			Payload: json.RawMessage(`{}`),
		}))
	}
	require.NoError(t, repo.UpsertHijack(ctx, cfradar.HijackRow{
		ID: 7700001, Payload: json.RawMessage(`{}`),
	}))

	hasEnded, err := repo.KnownOutages(ctx, []string{"active", "over", "new"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"active": false, "over": true}, hasEnded)

	hijacks, err := repo.KnownHijackIDs(ctx, []int64{7700001, 7700002})
	require.NoError(t, err)
	require.Equal(t, map[int64]bool{7700001: true}, hijacks)
}

func TestRepo_KnownHandlesEmptySlice(t *testing.T) {
	repo := cfradar.NewRepo(testdb.New(t))
	ctx := context.Background()

	out, err := repo.KnownOutages(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, out)

	hij, err := repo.KnownHijackIDs(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, hij)
}
