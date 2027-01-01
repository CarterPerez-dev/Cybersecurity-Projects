/*
©AngelaMos | 2026
handler_test.go

Tests for what an admin is shown about the server, and that nobody else is

The databases are only functions here, so the tests need none.

Tests:
  Nobody but an admin gets into any of the routes
  A database that does not answer a ping is reported, and everything else is
    shown all the same
  Each number of the connection pools has its own name, on every route

Connects to:
  handler.go - the code under test
  auth.go (middleware) - RequireAdmin() is in front of the routes
*/

package admin_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/admin"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

const (
	poolOfPostgres = `{"max_open_connections":1,"open_connections":2,
		"in_use":3,"idle":4,"wait_count":5,"wait_duration":"6s",
		"max_idle_closed":7,"max_idle_time_closed":8,"max_lifetime_closed":9}`
	poolOfRedis = `{"hits":1,"misses":2,"timeouts":3,"total_conns":4,
		"idle_conns":5,"stale_conns":6}`
)

func apiFor(role string, postgres, redisFailure error) *chi.Mux {
	signedIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(context.WithValue(
					r.Context(), middleware.UserRoleKey, role)))
			},
		)
	}
	api := chi.NewRouter()
	admin.NewHandler(admin.HandlerConfig{
		DBPing:    func(context.Context) error { return postgres },
		RedisPing: func(context.Context) error { return redisFailure },
		DBStats: func() sql.DBStats {
			return sql.DBStats{
				MaxOpenConnections: 1, OpenConnections: 2, InUse: 3, Idle: 4,
				WaitCount: 5, WaitDuration: 6 * time.Second, MaxIdleClosed: 7,
				MaxIdleTimeClosed: 8, MaxLifetimeClosed: 9,
			}
		},
		RedisStats: func() *redis.PoolStats {
			return &redis.PoolStats{
				Hits: 1, Misses: 2, Timeouts: 3, TotalConns: 4, IdleConns: 5,
				StaleConns: 6,
			}
		},
	}).RegisterRoutes(api, signedIn, middleware.RequireAdmin)
	return api
}

func ask(api http.Handler, path string) *httptest.ResponseRecorder {
	runtime.GC()
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func dataOf[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code)
	var answer struct {
		Data T `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
	return answer.Data
}

func TestHandler_OnlyAdminsUseTheRoutes(t *testing.T) {
	for role, status := range map[string]int{
		"user": http.StatusForbidden, "admin": http.StatusOK,
	} {
		api, routes := apiFor(role, nil, nil), 0
		require.NoError(t, chi.Walk(api, func(
			_, route string,
			_ http.Handler,
			_ ...func(http.Handler) http.Handler,
		) error {
			routes++
			require.Equal(t, status, ask(api, route).Code,
				"%s for the role %s", route, role)
			return nil
		}))
		require.Equal(t, 4, routes)
	}
}

func TestHandler_SaysWhichDatabaseDoesNotAnswer(t *testing.T) {
	refused := errors.New("connection refused")
	for _, tc := range []struct{ postgres, redis error }{
		{nil, nil}, {refused, nil}, {nil, refused},
	} {
		shown := dataOf[map[string]json.RawMessage](t, ask(
			apiFor("admin", tc.postgres, tc.redis), "/admin/stats"))
		require.JSONEq(t, fmt.Sprintf(`{"healthy":%t,"stats":%s}`,
			tc.postgres == nil, poolOfPostgres), string(shown["database"]))
		require.JSONEq(t, fmt.Sprintf(`{"healthy":%t,"stats":%s}`,
			tc.redis == nil, poolOfRedis), string(shown["redis"]))
		requireNumbersOfGo(t, shown["runtime"])
	}
}

func requireNumbersOfGo(t *testing.T, shown json.RawMessage) {
	t.Helper()
	var numbers map[string]any
	require.NoError(t, json.Unmarshal(shown, &numbers))
	require.Equal(t, runtime.Version(), numbers["go_version"])
	require.InDelta(t, runtime.NumCPU(), numbers["num_cpu"], 0)
	for _, name := range []string{
		"num_goroutine", "mem_alloc_bytes", "mem_sys_bytes", "num_gc",
	} {
		require.Positive(t, numbers[name], name)
	}
}

func TestHandler_ShowsEachPartByItself(t *testing.T) {
	api := apiFor("admin", nil, nil)
	require.JSONEq(t, poolOfPostgres, string(
		dataOf[json.RawMessage](t, ask(api, "/admin/stats/db"))))
	require.JSONEq(t, poolOfRedis, string(
		dataOf[json.RawMessage](t, ask(api, "/admin/stats/redis"))))
	requireNumbersOfGo(t,
		dataOf[json.RawMessage](t, ask(api, "/admin/stats/runtime")))
}
