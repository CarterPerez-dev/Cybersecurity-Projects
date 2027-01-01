/*
©AngelaMos | 2026
repo_test.go

Tests for the SQL of the outages, with Postgres in a container

Tests:
  A second Upsert changes the end, the countries, the ASNs and the cause
  Known returns only stored outages, and says which of them are over
  Active returns those without an end, oldest first, but none that is too old
  Recent returns the newest first, and no more than the limit
  Active and Recent leave out what another feed has reported

Connects to:
  repo.go - the code under test
  tracker_test.go - names the source, and uses the helpers in this file
  testdb.go - starts Postgres
*/

package outage_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func inParaguay(id string, start time.Time) outage.Outage {
	return outage.Outage{
		ID: id, StartDate: start, Locations: []string{"PY"}, ASNs: []int64{},
	}
}

func stored(t *testing.T, repo *outage.Repo) []outage.Outage {
	t.Helper()
	payloads, err := repo.Recent(t.Context(), 10)
	require.NoError(t, err)
	outages := make([]outage.Outage, len(payloads))
	for i, payload := range payloads {
		require.NoError(t, json.Unmarshal(payload, &outages[i]))
	}
	return outages
}

func TestRepo_UpsertUpdatesAKnownOutage(t *testing.T) {
	db := testdb.New(t)
	repo := outage.NewRepo(db, source)
	started := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	ended := started.Add(time.Hour)
	o := inParaguay("out-1", started)
	require.NoError(t, repo.Upsert(t.Context(), o))

	o.EndDate = &ended
	o.Locations = []string{"DE", "AT"}
	o.ASNs = []int64{4200000001}
	o.Reason, o.OutageType = "CABLE_CUT", "REGIONAL"
	require.NoError(t, repo.Upsert(t.Context(), o))
	require.Equal(t, []outage.Outage{o}, stored(t, repo))

	var row struct {
		StartedAt  time.Time      `db:"started_at"`
		EndedAt    time.Time      `db:"ended_at"`
		Locations  pq.StringArray `db:"locations"`
		ASNs       pq.Int64Array  `db:"asns"`
		Cause      string         `db:"cause"`
		OutageType string         `db:"outage_type"`
	}
	require.NoError(t, db.Get(&row, `
		SELECT started_at, ended_at, locations, asns, cause, outage_type
		  FROM outage_events`))
	require.True(t, started.Equal(row.StartedAt))
	require.True(t, ended.Equal(row.EndedAt))
	require.EqualValues(t, o.Locations, row.Locations)
	require.EqualValues(t, o.ASNs, row.ASNs)
	require.Equal(t, "CABLE_CUT", row.Cause)
	require.Equal(t, "REGIONAL", row.OutageType)
}

func TestRepo_KnownReturnsOnlyStoredOnes(t *testing.T) {
	repo := outage.NewRepo(testdb.New(t), source)
	now := time.Now().UTC()
	for id, end := range map[string]*time.Time{"active": nil, "over": &now} {
		o := inParaguay(id, now)
		o.EndDate = end
		require.NoError(t, repo.Upsert(t.Context(), o))
	}

	hasEnded, err := repo.Known(t.Context(), []string{"active", "over", "new"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"active": false, "over": true}, hasEnded)

	none, err := repo.Known(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, none)
}

func TestRepo_ActiveReturnsWhatItsSourceHasNotSeenTheEndOf(t *testing.T) {
	db := testdb.New(t)
	repo := outage.NewRepo(db, source)
	now := time.Now().UTC().Truncate(time.Second)
	outages := map[string]outage.Outage{}
	for id, daysAgo := range map[string]int{
		"new": 1, "old": 20, "too old": 40, "over": 2,
	} {
		o := inParaguay(id, now.AddDate(0, 0, -daysAgo))
		if id == "over" {
			o.EndDate = &now
		}
		outages[id] = o
		require.NoError(t, repo.Upsert(t.Context(), o))
	}
	require.NoError(t, outage.NewRepo(db, "another").Upsert(
		t.Context(), inParaguay("another", now)))

	active, err := repo.Active(t.Context(), now.AddDate(0, 0, -30))
	require.NoError(t, err)
	require.Equal(t,
		[]outage.Outage{outages["old"], outages["new"]}, active)
}

func TestRepo_ListsTheNewestOutagesOfItsSource(t *testing.T) {
	db := testdb.New(t)
	now := time.Now().UTC().Truncate(time.Second)
	repos := map[string]*outage.Repo{}
	for _, source := range []string{"ioda", "cfradar"} {
		repos[source] = outage.NewRepo(db, source)
		for i := range 3 {
			require.NoError(t, repos[source].Upsert(t.Context(), inParaguay(
				source+string(rune('0'+i)),
				now.Add(-time.Duration(i)*time.Hour),
			)))
		}
	}
	for source, repo := range repos {
		require.Len(t, stored(t, repo), 3)
		newest, err := repo.Recent(t.Context(), 2)
		require.NoError(t, err)
		require.Len(t, newest, 2)
		require.Contains(t, string(newest[0]), `"`+source+`0"`)
		require.Contains(t, string(newest[1]), `"`+source+`1"`)
	}

	empty, err := outage.NewRepo(db, "another").Recent(t.Context(), 10)
	require.NoError(t, err)
	require.Equal(t, []json.RawMessage{}, empty)
}
