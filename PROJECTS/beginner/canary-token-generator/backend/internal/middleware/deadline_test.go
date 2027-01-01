/*
©AngelaMos | 2026
deadline_test.go

Test for the limit of a request, with a Postgres that hangs

Tests:
  A request that waits for Postgres ends at the limit, and leaves no connection
    of the pool in use
  A request that is done earlier is not held up

Connects to:
  deadline.go - the code under test
  silent_postgres.go - is the Postgres that hangs
*/

package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testutil"
)

func TestDeadline_EndsTheWaitForAPostgresThatHangs(t *testing.T) {
	const limit = 12 * time.Second
	url := testutil.SilentPostgres(t)
	synctest.Test(t, func(t *testing.T) {
		db := sqlx.MustOpen("pgx", url)
		var queryErr error
		h := middleware.Deadline(limit)(http.HandlerFunc(
			func(_ http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/query" {
					_, queryErr = db.ExecContext(r.Context(), "SELECT 1")
				}
			},
		))
		start := time.Now()
		ask := func(path string) time.Duration {
			h.ServeHTTP(
				httptest.NewRecorder(),
				httptest.NewRequest(http.MethodGet, path, nil),
			)
			return time.Since(start)
		}

		require.Zero(t, ask("/"))
		require.Equal(t, limit, ask("/query"))

		require.ErrorIs(t, queryErr, context.DeadlineExceeded)
		require.Zero(t, db.Stats().InUse)
		require.NoError(t, db.Close())
	})
}
