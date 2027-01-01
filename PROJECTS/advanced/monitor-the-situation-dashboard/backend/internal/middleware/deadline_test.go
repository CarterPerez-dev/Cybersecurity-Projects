/*
©AngelaMos | 2026
deadline_test.go

Tests for the end of a request that has no answer yet

Tests:
  A request that waits for a Postgres that hangs gets a 503 as soon as its time
    is over
  A request ends when its client leaves, or at its deadline if it must not stop
    halfway

Connects to:
  deadline.go - the code under test
  response.go (core) - makes the 503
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

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func TestDeadline_ARequestDoesNotWaitForAPostgresThatHangs(t *testing.T) {
	const limit = 12 * time.Second
	synctest.Test(t, func(t *testing.T) {
		db := testdb.NewSilentPostgres(t)
		h := middleware.Deadline(limit)(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				_, err := db.ExecContext(r.Context(), "SELECT 1")
				core.InternalServerError(w, err)
			}))

		started := time.Now()
		w := request(h, visitor)
		require.Equal(t, limit, time.Since(started))
		require.Equal(t, http.StatusServiceUnavailable, w.Code)
		require.JSONEq(t, `{"success":false,"error":{"code":"TIMEOUT",
			"message":"the answer took too long, try again later"}}`,
			w.Body.String())
	})
}

func TestRunToEnd_ARequestOutlivesItsClientButNotItsDeadline(t *testing.T) {
	const limit = 12 * time.Second
	synctest.Test(t, func(t *testing.T) {
		untilItEnds := http.HandlerFunc(
			func(_ http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			})
		for _, tc := range []struct {
			h     http.Handler
			lasts time.Duration
		}{
			{untilItEnds, time.Second},
			{middleware.RunToEnd(untilItEnds), limit},
		} {
			client, leave := context.WithCancel(t.Context())
			time.AfterFunc(time.Second, leave)
			started := time.Now()
			middleware.Deadline(limit)(tc.h).ServeHTTP(
				httptest.NewRecorder(),
				httptest.NewRequestWithContext(
					client, http.MethodDelete, "/", nil))
			require.Equal(t, tc.lasts, time.Since(started))
		}
	})
}
