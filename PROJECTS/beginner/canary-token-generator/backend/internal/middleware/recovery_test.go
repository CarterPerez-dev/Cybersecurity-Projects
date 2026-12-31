/*
©AngelaMos | 2026
recovery_test.go

Tests for Recovery, with handlers that panic and one that does not

Tests:
  A panic becomes a 500 with a JSON error, and its text is in the log
  The log has the request ID and the route, but not the ID in the path
  Without a panic the answer stays as it is

Connects to:
  recovery.go - the code under test
  request_id.go - sets the request ID
  logging_test.go - has secretRoutes()
*/

package middleware_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRecovery_PanicReturns500(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	h := middleware.Recovery(
		logger,
	)(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("boom")
		}),
	)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	h.ServeHTTP(w, r)

	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.Contains(t, w.Body.String(), `"INTERNAL_ERROR"`)
	require.Contains(t, buf.String(), "handler panic")
	require.Contains(t, buf.String(), "boom")
}

func TestRecovery_NoPanicPassesThrough(t *testing.T) {
	h := middleware.Recovery(
		quietLogger(),
	)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTeapot)
			if _, err := w.Write([]byte("ok")); err != nil {
				t.Fatalf("write: %v", err)
			}
		}),
	)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

	require.Equal(t, http.StatusTeapot, w.Code)
	require.Equal(t, "ok", w.Body.String())
}

func TestRecovery_LogsRequestID(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	chain := middleware.RequestID(
		middleware.Recovery(
			logger,
		)(
			http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				panic("boom")
			}),
		),
	)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("X-Request-ID", "test-rid-123")
	chain.ServeHTTP(w, r)

	require.Contains(t, buf.String(), "test-rid-123")
}

func TestRecovery_NamesTheRouteWithoutTheID(t *testing.T) {
	var log bytes.Buffer
	r := chi.NewRouter()
	r.Use(middleware.Recovery(slog.New(slog.NewTextHandler(&log, nil))))
	r.Group(secretRoutes(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))

	r.ServeHTTP(
		httptest.NewRecorder(),
		httptest.NewRequest(http.MethodDelete, "/api/m/"+manageID, nil),
	)

	require.Contains(t, log.String(), "route=/api/m/{link_id} ")
	require.NotContains(t, log.String(), manageID)
}
