/*
©AngelaMos | 2026
repo_test.go

Tests for the stored CVEs and scores, with a Postgres in a container

Tests:
  An update returns the rating from before and does not erase the score
  The KEV flag follows the catalog
  UpdateEPSS stores all scores and returns the CVEs that rose to the threshold
  CVEs are counted by the hour in which they were published, for one day
  The recent CVEs are listed by their last change, the newest first

Connects to:
  repo.go - the code under test
  collector_test.go - uses store(), addToKEV() and scores() as well
  testdb.go - starts Postgres
*/

package cve_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func store(
	t *testing.T,
	repo *cve.Repo,
	id string,
	published time.Time,
) cve.Row {
	t.Helper()
	row, _, err := repo.Upsert(context.Background(), cve.Row{
		CveID:        id,
		Published:    published,
		LastModified: published,
		Severity:     "MEDIUM",
		CVSS:         5.0,
		Payload:      json.RawMessage(`{"v": 1}`),
	})
	require.NoError(t, err)
	return row
}

func addToKEV(t *testing.T, db *sqlx.DB, id string) {
	t.Helper()
	_, err := db.Exec(`
		INSERT INTO kev_entries (cve_id, date_added, payload)
		VALUES ($1, now(), '{}')`, id)
	require.NoError(t, err)
}

func scores(percentiles map[string]float64) map[string]cve.EPSSScore {
	out := map[string]cve.EPSSScore{}
	for id, percentile := range percentiles {
		out[id] = cve.EPSSScore{
			CveID: id, Score: percentile / 2, Percentile: percentile,
		}
	}
	return out
}

func TestRepo_UpsertUpdatesTheRowAndKeepsItsScore(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	ctx := context.Background()

	stored, before, err := repo.Upsert(ctx, cve.Row{
		CveID:        "CVE-2026-0001",
		LastModified: time.Now().Add(-time.Hour),
		Severity:     "MEDIUM",
		CVSS:         5.0,
		Payload:      json.RawMessage(`{"v": 1}`),
	})
	require.NoError(t, err)
	require.Nil(t, stored.EPSSPercentile)
	require.Nil(t, before)

	score, percentile := 0.9512, 0.9988
	stored.EPSSScore, stored.EPSSPercentile = &score, &percentile
	_, before, err = repo.Upsert(ctx, stored)
	require.NoError(t, err)
	require.Equal(t, &cve.Rating{CVSS: 5.0}, before)

	modified := stored
	modified.LastModified = time.Now()
	modified.Severity = "HIGH"
	modified.CVSS = 7.5
	modified.Payload = json.RawMessage(`{"v": 2}`)
	modified.EPSSScore, modified.EPSSPercentile = nil, nil
	stored, before, err = repo.Upsert(ctx, modified)
	require.NoError(t, err)
	require.Equal(t,
		&cve.Rating{CVSS: 5.0, EPSSPercentile: &percentile}, before)

	require.WithinDuration(t,
		modified.LastModified, stored.LastModified, time.Millisecond)
	require.Equal(t, "HIGH", stored.Severity)
	require.InDelta(t, 7.5, stored.CVSS, 0.0001)
	require.JSONEq(t, `{"v": 2}`, string(stored.Payload))
	require.InDelta(t, 0.9512, *stored.EPSSScore, 0.0001)
	require.InDelta(t, 0.9988, *stored.EPSSPercentile, 0.0001)

	recent, err := repo.RecentByLastModified(ctx, 1)
	require.NoError(t, err)
	require.Equal(t, []cve.Row{stored}, recent)
}

func TestRepo_TellsWhetherACVEIsInTheKEVCatalog(t *testing.T) {
	db := testdb.New(t)
	repo := cve.NewRepo(db)
	now := time.Now()

	require.False(t, store(t, repo, "CVE-2026-0001", now).InKEV)
	store(t, repo, "CVE-2026-0002", now.Add(-time.Hour))
	addToKEV(t, db, "CVE-2026-0001")
	require.True(t, store(t, repo, "CVE-2026-0001", now).InKEV)

	recent, err := repo.RecentByLastModified(context.Background(), 5)
	require.NoError(t, err)
	require.Len(t, recent, 2)
	require.True(t, recent[0].InKEV)
	require.False(t, recent[1].InKEV)
}

func TestRepo_UpdateEPSSReturnsTheCVEsThatRoseToTheThreshold(t *testing.T) {
	db := testdb.New(t)
	repo := cve.NewRepo(db)
	ctx := context.Background()
	for _, id := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"} {
		store(t, repo, id, time.Now())
	}
	addToKEV(t, db, "CVE-2")

	risen, err := repo.UpdateEPSS(ctx, scores(map[string]float64{
		"CVE-1": 0.96, "CVE-2": 0.5, "CVE-3": 0.94, "CVE-unknown": 0.99,
	}), 0.95)
	require.NoError(t, err)
	require.Len(t, risen, 1)
	require.Equal(t, "CVE-1", risen[0].CveID)

	risen, err = repo.UpdateEPSS(ctx, scores(map[string]float64{
		"CVE-1": 0.97, "CVE-2": 0.95, "CVE-3": 0.2,
	}), 0.95)
	require.NoError(t, err)
	require.Len(t, risen, 1)
	require.Equal(t, "CVE-2", risen[0].CveID)
	require.True(t, risen[0].InKEV)

	stored := map[string]cve.Row{}
	recent, err := repo.RecentByLastModified(ctx, 10)
	require.NoError(t, err)
	for _, row := range recent {
		stored[row.CveID] = row
	}
	for id, percentile := range map[string]float64{
		"CVE-1": 0.97, "CVE-2": 0.95, "CVE-3": 0.2,
	} {
		require.InDelta(t,
			percentile, *stored[id].EPSSPercentile, 0.0001, id)
		require.InDelta(t, percentile/2, *stored[id].EPSSScore, 0.0001, id)
	}
	require.Nil(t, stored["CVE-4"].EPSSPercentile)
	require.Nil(t, stored["CVE-4"].EPSSScore)
}

func TestRepo_PublishedPerHourCountsEveryStoredCVE(t *testing.T) {
	db := testdb.New(t)
	now := time.Now().UTC()

	_, err := db.Exec(`
		INSERT INTO cve_events (cve_id, published, last_modified, payload)
		SELECT 'CVE-2019-' || n, $1::timestamptz - interval '7 years', $1,
		       '{}'::jsonb
		  FROM generate_series(1, 180) n
		UNION ALL
		SELECT 'CVE-2026-' || n, $1::timestamptz - n * interval '9 minutes',
		       $1::timestamptz - n * interval '9 minutes', '{}'::jsonb
		  FROM generate_series(1, 170) n`, now)
	require.NoError(t, err)

	hourly, err := cve.NewRepo(db).PublishedPerHour(context.Background(), now)
	require.NoError(t, err)
	require.Len(t, hourly, 24)
	require.Equal(t, 6, hourly[23])
	total := 0
	for _, n := range hourly {
		total += n
	}
	require.Equal(t, 159, total)
}

func TestRepo_RecentByLastModifiedOrdered(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	now := time.Now()
	for i, id := range []string{"CVE-A", "CVE-B", "CVE-C"} {
		store(t, repo, id, now.Add(-time.Duration(10-i)*time.Hour))
	}

	rows, err := repo.RecentByLastModified(context.Background(), 3)
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.Equal(t, "CVE-C", rows[0].CveID)
	require.Equal(t, "CVE-B", rows[1].CveID)
	require.Equal(t, "CVE-A", rows[2].CveID)
}
