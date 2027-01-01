/*
©AngelaMos | 2026
handler_test.go

Tests for what the backend says about its own health

They run in synctest bubbles, so a database that hangs takes no time.

Tests:
  It is alive until the shutdown begins, but it can be alive and not ready. It
    says so in JSON that no cache may keep
  It is ready while Postgres and Redis answer, and says which of them does not
  It waits five seconds for one that hangs

Connects to:
  handler.go - the code under test
*/

package health_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/health"
)

type database struct {
	failure error
	hangs   bool
}

func (d database) Ping(ctx context.Context) error {
	if d.hangs {
		<-ctx.Done()
		return ctx.Err()
	}
	return d.failure
}

func ask(h *health.Handler, path string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	h.RegisterRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func TestHandler_IsAliveUntilTheShutdownBegins(t *testing.T) {
	const ok, stops = "ok", "shutting_down"
	h := health.NewHandler(database{}, database{})
	requireStatus := func(healthz, livez, readyz string) {
		t.Helper()
		for path, status := range map[string]string{
			"/healthz": healthz, "/livez": livez, "/readyz": readyz,
		} {
			w := ask(h, path)
			code := http.StatusServiceUnavailable
			if status == ok {
				code = http.StatusOK
			}
			require.Equal(t, code, w.Code, path)
			require.Contains(t, w.Body.String(), `{"status":"`+status+`"`)
			require.Equal(t, http.Header{
				"Content-Type":  {"application/json"},
				"Cache-Control": {"no-cache, no-store, must-revalidate"},
			}, w.Header())
		}
	}
	requireStatus(ok, ok, ok)
	h.SetReady(false)
	requireStatus(ok, ok, "not_ready")
	h.SetReady(true)
	h.SetShutdown(true)
	requireStatus(stops, stops, stops)
}

func TestHandler_IsReadyWhileBothDatabasesAnswer(t *testing.T) {
	const answers = `"healthy":true,"latency":"0s"`
	const fails = `"healthy":false,"latency":"0s","message":"ping failed"`
	const hangs = `"healthy":false,"latency":"5s","message":"ping failed"`
	refused := errors.New("connection refused")
	for name, tc := range map[string]struct {
		postgres, redis database
		code            int
		status          string
		checks          [2]string
	}{
		"both answer": {
			code: http.StatusOK, status: "ok",
			checks: [2]string{answers, answers},
		},
		"Postgres fails": {
			postgres: database{failure: refused},
			code:     http.StatusServiceUnavailable, status: "degraded",
			checks: [2]string{fails, answers},
		},
		"Redis fails": {
			redis: database{failure: refused},
			code:  http.StatusServiceUnavailable, status: "degraded",
			checks: [2]string{answers, fails},
		},
		"both hang": {
			postgres: database{hangs: true}, redis: database{hangs: true},
			code: http.StatusServiceUnavailable, status: "degraded",
			checks: [2]string{hangs, hangs},
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				w := ask(health.NewHandler(tc.postgres, tc.redis), "/readyz")
				require.LessOrEqual(t, time.Since(started), 5*time.Second)
				require.Equal(t, tc.code, w.Code)
				require.JSONEq(t, `{"status":"`+tc.status+`","checks":[
					{"name":"database",`+tc.checks[0]+`},
					{"name":"redis",`+tc.checks[1]+`}]}`, w.Body.String())
			})
		})
	}
}
