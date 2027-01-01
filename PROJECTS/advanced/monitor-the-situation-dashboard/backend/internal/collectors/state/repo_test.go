/*
©AngelaMos | 2026
repo_test.go

Tests for the stored states of the collectors, with a Postgres in a container

Tests:
  An error is stored next to the last success, and the event counts add up
  An error that quotes broken text or a zero byte is stored all the same
  A Postgres that hangs holds up a collector for five seconds and no longer
  LastSuccess is 1970 without a success, and an error does not change it
  The rows are sorted by the name of the collector

Connects to:
  repo.go - the code under test
  client.go (httpx) - makes the errors, which quote the answer of a server
  testdb.go - starts Postgres
  silent_postgres.go - is the one that hangs
*/

package state_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/state"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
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

func refusal(t *testing.T, page string) string {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(page))
		}),
	)
	defer srv.Close()
	_, err := httpx.New(httpx.Config{
		Name: "refused", BaseURL: srv.URL, Rate: rate.Inf,
	}).GetBytes(t.Context(), "/", nil, 1)
	require.Error(t, err)
	return err.Error()
}

func TestRepo_RecordsAnErrorThatQuotesBrokenText(t *testing.T) {
	const quoted, twoBytes = 4096, "é"
	upToTheLastByte := strings.Repeat("a", quoted-1)
	repo := state.NewRepo(testdb.New(t))
	for name, tc := range map[string]struct{ page, stored string }{
		"another encoding": {
			"Acc\xe8s refus\xe9", "Acc\uFFFDs refus\uFFFD",
		},
		"a character that is cut in two": {
			upToTheLastByte + twoBytes, upToTheLastByte + "\uFFFD",
		},
		"a zero byte": {"no\x00access", "no\uFFFDaccess"},
		"plain text":  {"Accès refusé", "Accès refusé"},
	} {
		t.Run(name, func(t *testing.T) {
			repo.RecordError(t.Context(), name, refusal(t, tc.page))

			rows, err := repo.All(t.Context())
			require.NoError(t, err)
			i := slices.IndexFunc(rows, func(row state.Row) bool {
				return row.Name == name
			})
			require.NotEqual(t, -1, i)
			require.Equal(t, state.StateDegraded, rows[i].State)
			require.Equal(t,
				"client error 403: "+tc.stored, rows[i].LastError)
		})
	}
}

func TestRepo_ACollectorDoesNotWaitForAPostgresThatHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := state.NewRepo(testdb.NewSilentPostgres(t))
		started := time.Now()
		repo.RecordSuccess(t.Context(), "iss", 1)
		require.Equal(t, 5*time.Second, time.Since(started))
		repo.RecordError(t.Context(), "iss", "upstream 503")
		require.Equal(t, 10*time.Second, time.Since(started))
	})
}

func TestRepo_LastSuccessIsNotTheLastPoll(t *testing.T) {
	db := testdb.New(t)
	repo := state.NewRepo(db)
	ctx := context.Background()

	lastSuccess := func() time.Time {
		at, err := repo.LastSuccess(ctx, "ioda")
		require.NoError(t, err)
		return at.UTC()
	}
	require.Equal(t, time.Unix(0, 0).UTC(), lastSuccess())
	repo.RecordError(ctx, "ioda", "upstream 503")
	require.Equal(t, time.Unix(0, 0).UTC(), lastSuccess())

	repo.RecordSuccess(ctx, "usgs", 1)
	repo.RecordSuccess(ctx, "ioda", 1)
	_, err := db.Exec(`
		UPDATE collector_state SET last_success_at = '2026-12-26T12:00:00Z'
		 WHERE name = 'ioda'`)
	require.NoError(t, err)
	repo.RecordError(ctx, "ioda", "upstream 503")
	require.Equal(t,
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC), lastSuccess())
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
