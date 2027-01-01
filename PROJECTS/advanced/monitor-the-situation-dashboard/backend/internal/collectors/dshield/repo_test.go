/*
©AngelaMos | 2026
repo_test.go

Test for the stored DShield lists, with a Postgres in a container

Tests:
  Lists of another time or kind are kept side by side
  A second list with the same time and kind replaces the first

Connects to:
  repo.go - the code under test
  testdb.go - starts Postgres
*/

package dshield_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestRepo_KeepsOneListForEachTimeAndKind(t *testing.T) {
	type list struct {
		At      time.Time       `db:"ts"`
		Kind    string          `db:"kind"`
		Payload json.RawMessage `db:"payload"`
	}
	db := testdb.New(t)
	repo := dshield.NewRepo(db)
	now := time.Now().UTC().Truncate(time.Second)
	hourAgo := now.Add(-time.Hour)
	for _, l := range []list{
		{now, "topports", json.RawMessage(`[{"port": "22"}]`)},
		{hourAgo, "topports", json.RawMessage(`[{"port": "23"}]`)},
		{now, "sources", json.RawMessage(`[{"ip": "192.0.2.1"}]`)},
		{now, "topports", json.RawMessage(`[{"port": "22", "records": 9}]`)},
	} {
		require.NoError(t,
			repo.PutSnapshot(t.Context(), l.At, l.Kind, l.Payload))
	}

	var stored []list
	require.NoError(t, db.Select(&stored, `
		SELECT ts, kind, payload FROM dshield_snapshots ORDER BY ts, kind`))
	for i := range stored {
		stored[i].At = stored[i].At.UTC()
	}
	require.Equal(t, []list{
		{hourAgo, "topports", json.RawMessage(`[{"port": "23"}]`)},
		{now, "sources", json.RawMessage(`[{"ip": "192.0.2.1"}]`)},
		{now, "topports", json.RawMessage(`[{"port": "22", "records": 9}]`)},
	}, stored)
}
