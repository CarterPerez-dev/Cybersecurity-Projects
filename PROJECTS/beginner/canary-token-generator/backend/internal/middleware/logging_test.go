/*
©AngelaMos | 2026
logging_test.go

Tests for the line that every request leaves in the log

secretRoutes has the routes of the backend with an ID in their path. Whoever
reads the log must not learn an ID there, because a manage ID can delete a
token.

Tests:
  The line names the route, and the ID in the path is nowhere in it
  A path that has no route is left out
  A 4xx is a warning, and a 5xx is an error

Connects to:
  logging.go - the code under test
  recovery_test.go, tracing_test.go - use secretRoutes() as well
*/

package middleware_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

const (
	manageID = "9b1d2c8a-1d23-4567-89ab-cdef01234567"
	canaryID = "k7m2p9x4q1ab"
)

func secretRoutes(answer http.HandlerFunc) func(chi.Router) {
	return func(r chi.Router) {
		r.HandleFunc("/c/{id}", answer)
		r.HandleFunc("/c/{id}/*", answer)
		r.HandleFunc("/k/{id}/*", answer)
		r.Route("/api", func(api chi.Router) {
			api.Get("/m/{link_id}", answer)
			api.Delete("/m/{link_id}", answer)
		})
	}
}

func logOf(
	t *testing.T,
	answer http.HandlerFunc,
	method, path string,
) string {
	t.Helper()
	var log bytes.Buffer
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Logger(slog.New(slog.NewTextHandler(&log, nil))))
	r.Group(secretRoutes(answer))
	r.ServeHTTP(
		httptest.NewRecorder(), httptest.NewRequest(method, path, nil),
	)
	return log.String()
}

func answerWith(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}
}

func TestLogger_NamesTheRouteWithoutTheID(t *testing.T) {
	for _, tc := range []struct{ method, path, route string }{
		{http.MethodGet, "/api/m/" + manageID, "/api/m/{link_id}"},
		{http.MethodDelete, "/api/m/" + manageID, "/api/m/{link_id}"},
		{http.MethodGet, "/c/" + canaryID, "/c/{id}"},
		{http.MethodPost, "/c/" + canaryID + "/api/v1/series", "/c/{id}/*"},
		{http.MethodGet, "/k/" + canaryID + "/api", "/k/{id}/*"},
	} {
		t.Run(tc.method+" "+tc.route, func(t *testing.T) {
			line := logOf(t, answerWith(http.StatusOK), tc.method, tc.path)

			require.Contains(t, line, "method="+tc.method)
			require.Contains(t, line, "route="+tc.route+" ")
			require.NotContains(t, line, manageID)
			require.NotContains(t, line, canaryID)
		})
	}
}

func TestLogger_LeavesOutAPathWithoutARoute(t *testing.T) {
	for _, path := range []string{
		"/api/m/" + manageID + "/events",
		"/m/" + manageID,
		"/" + manageID,
	} {
		t.Run(path, func(t *testing.T) {
			line := logOf(
				t, answerWith(http.StatusOK), http.MethodGet, path,
			)

			require.Contains(t, line, "status=404")
			require.NotContains(t, line, manageID)
		})
	}
}

func TestLogger_LevelFollowsTheStatus(t *testing.T) {
	for status, level := range map[int]string{
		http.StatusOK:                  "level=INFO",
		http.StatusNotModified:         "level=INFO",
		http.StatusBadRequest:          "level=WARN",
		http.StatusTooManyRequests:     "level=WARN",
		http.StatusInternalServerError: "level=ERROR",
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			line := logOf(
				t, answerWith(status), http.MethodGet, "/c/"+canaryID,
			)

			require.Contains(t, line, level)
		})
	}
}
