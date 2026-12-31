/*
©AngelaMos | 2026
repo_test.go

Tests for the stored DShield lists, with a Postgres in a container

Tests:
  A stored list is returned as it was
  A second list with the same time and kind replaces the first
  LatestByKind returns the newest list first

Connects to:
  repo.go - the code under test
  testdb.go - starts Postgres
*/

package dshield_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestRepo_PutSnapshotAndReadLatest(t *testing.T) {
	repo := dshield.NewRepo(testdb.New(t))
	ctx := context.Background()

	ts := time.Now().UTC().Truncate(time.Second)
	payload := json.RawMessage(`[{"port":"22","records":1234}]`)

	require.NoError(t, repo.PutSnapshot(ctx, ts, "topports", payload))

	rows, err := repo.LatestByKind(ctx, "topports", 1)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.True(t, ts.Equal(rows[0].TS), "expected %s == %s", ts, rows[0].TS)
	require.Equal(t, "topports", rows[0].Kind)
	require.JSONEq(t, string(payload), string(rows[0].Payload))
}

func TestRepo_PutSnapshotIsIdempotentOnConflict(t *testing.T) {
	repo := dshield.NewRepo(testdb.New(t))
	ctx := context.Background()

	ts := time.Now().UTC().Truncate(time.Second)
	first := json.RawMessage(`[{"port":"22"}]`)
	second := json.RawMessage(`[{"port":"22","records":99}]`)

	require.NoError(t, repo.PutSnapshot(ctx, ts, "topports", first))
	require.NoError(t, repo.PutSnapshot(ctx, ts, "topports", second))

	rows, err := repo.LatestByKind(ctx, "topports", 1)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.JSONEq(t, string(second), string(rows[0].Payload))
}

func TestRepo_LatestByKindIsOrderedDesc(t *testing.T) {
	repo := dshield.NewRepo(testdb.New(t))
	ctx := context.Background()

	t1 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	t2 := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)
	t3 := time.Now().UTC().Truncate(time.Second)

	require.NoError(
		t,
		repo.PutSnapshot(ctx, t1, "sources", json.RawMessage(`[{"i":1}]`)),
	)
	require.NoError(
		t,
		repo.PutSnapshot(ctx, t3, "sources", json.RawMessage(`[{"i":3}]`)),
	)
	require.NoError(
		t,
		repo.PutSnapshot(ctx, t2, "sources", json.RawMessage(`[{"i":2}]`)),
	)

	rows, err := repo.LatestByKind(ctx, "sources", 3)
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.True(t, t3.Equal(rows[0].TS))
	require.True(t, t2.Equal(rows[1].TS))
	require.True(t, t1.Equal(rows[2].TS))
}
