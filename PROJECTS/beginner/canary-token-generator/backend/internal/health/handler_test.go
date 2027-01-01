/*
©AngelaMos | 2026
handler_test.go

Tests for the three health routes, with fakes for Postgres and Redis

Tests:
  /readyz answers 200 if both answer, and 503 if either does not
  Its answer names the dependency, but the reason is only in the log
  The log has a line when an outage begins and one when it is over, no matter
    how often somebody asks
  A client that hangs up does not turn a working dependency into an outage
  /healthz and /livez ask neither of them
  Once a shutdown has begun, all three answer 503

Connects to:
  handler.go - the code under test
*/

package health_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/health"
)

type dependency struct {
	outage error
	asked  int
}

func (d *dependency) Ping(ctx context.Context) error {
	d.asked++
	return errors.Join(ctx.Err(), d.outage)
}

type probe struct {
	handler         *health.Handler
	router          chi.Router
	postgres, redis dependency
	log             bytes.Buffer
}

func newProbe() *probe {
	p := &probe{router: chi.NewRouter()}
	p.handler = health.NewHandler(
		slog.New(slog.NewTextHandler(&p.log, nil)), &p.postgres, &p.redis,
	)
	p.handler.RegisterRoutes(p.router)
	return p
}

func (p *probe) get(path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	p.router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func TestReadyz_NeedsBothDependencies(t *testing.T) {
	t.Parallel()
	down := errors.New("connection refused on 10.0.0.7:5432")
	for name, tc := range map[string]struct {
		postgres, redis error
		status          int
		answer          string
		healthy         map[string]bool
	}{
		"both answer": {
			nil, nil, http.StatusOK, "ok",
			map[string]bool{"database": true, "redis": true},
		},
		"Postgres is away": {
			down, nil, http.StatusServiceUnavailable, "degraded",
			map[string]bool{"database": false, "redis": true},
		},
		"Redis is away": {
			nil, down, http.StatusServiceUnavailable, "degraded",
			map[string]bool{"database": true, "redis": false},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProbe()
			p.postgres.outage, p.redis.outage = tc.postgres, tc.redis

			w := p.get("/readyz")

			require.Equal(t, tc.status, w.Code)
			require.NotContains(t, w.Body.String(), "10.0.0.7")
			var body health.ReadinessResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			require.Equal(t, tc.answer, body.Status)
			healthy := map[string]bool{}
			for _, check := range body.Checks {
				healthy[check.Name] = check.Healthy
			}
			require.Equal(t, tc.healthy, healthy)
		})
	}
}

func TestReadyz_LogsTheReasonOncePerOutage(t *testing.T) {
	t.Parallel()
	p := newProbe()
	ask := func() string {
		p.log.Reset()
		for range 3 {
			p.get("/readyz")
		}
		return p.log.String()
	}
	require.Empty(t, ask())

	p.redis.outage = errors.New("too many clients")
	outage := ask()
	require.Equal(t, 1, strings.Count(outage, "\n"), outage)
	require.Contains(t, outage, "level=WARN")
	require.Contains(t, outage, "dependency=redis")
	require.Contains(t, outage, "too many clients")

	p.redis.outage = nil
	recovery := ask()
	require.Equal(t, 1, strings.Count(recovery, "\n"), recovery)
	require.Contains(t, recovery, "level=INFO")
	require.Contains(t, recovery, "dependency=redis")
}

func TestReadyz_AClientThatHangsUpIsNoOutage(t *testing.T) {
	t.Parallel()
	p := newProbe()
	hungUp, cancel := context.WithCancel(context.Background())
	cancel()
	w := httptest.NewRecorder()

	p.router.ServeHTTP(w, httptest.NewRequestWithContext(
		hungUp, http.MethodGet, "/readyz", nil,
	))

	require.Equal(t, http.StatusOK, w.Code)
	require.Empty(t, p.log.String())
}

func TestLiveness_AsksNoDependency(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/healthz", "/livez"} {
		p := newProbe()
		p.postgres.outage = errors.New("connection refused")

		w := p.get(path)

		require.Equal(t, http.StatusOK, w.Code)
		require.JSONEq(t, `{"status":"ok"}`, w.Body.String())
		require.Zero(t, p.postgres.asked+p.redis.asked)
	}
}

func TestShutdown_TurnsEveryAnswerIntoA503(t *testing.T) {
	t.Parallel()
	p := newProbe()

	p.handler.BeginShutdown()

	for _, path := range []string{"/healthz", "/livez", "/readyz"} {
		w := p.get(path)
		require.Equal(t, http.StatusServiceUnavailable, w.Code, path)
		require.JSONEq(t, `{"status":"shutting_down"}`, w.Body.String())
	}
	require.Zero(t, p.postgres.asked+p.redis.asked)
}

func TestIsProbe_KnowsTheThreeRoutes(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{
		"/healthz": true, "/livez": true, "/readyz": true,
		"/": false, "/c/healthz": false, "/health": false,
	} {
		require.Equal(t, want, health.IsProbe(
			httptest.NewRequest(http.MethodGet, path, nil),
		), path)
	}
}
