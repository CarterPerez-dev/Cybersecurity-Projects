/*
©AngelaMos | 2026
anymethod_test.go

Tests for AnyMethod, with common, rare and invented methods

Tests:
  A route for every method gets all of them, and sees the method that was sent
  A route for GET still answers 405 to the others, and an unknown path 404

Connects to:
  anymethod.go - the code under test
*/

package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

func TestAnyMethod_ReachesRoutesThatTakeEveryMethod(t *testing.T) {
	var seen string
	r := chi.NewRouter()
	r.Use(middleware.AnyMethod)
	r.HandleFunc("/c/{id}/*", func(_ http.ResponseWriter, r *http.Request) {
		seen = r.Method + " " + chi.URLParam(r, "id")
	})
	for _, method := range []string{
		http.MethodGet, http.MethodPost, http.MethodTrace,
		"QUERY", "PROPFIND", "LIST", "FOO", "get",
	} {
		t.Run(method, func(t *testing.T) {
			r.ServeHTTP(
				httptest.NewRecorder(),
				httptest.NewRequest(method, "/c/abc/v1", nil),
			)

			require.Equal(t, method+" abc", seen)
		})
	}
}

func TestAnyMethod_LeavesRoutesForOneMethodAlone(t *testing.T) {
	r := chi.NewRouter()
	r.Use(middleware.AnyMethod)
	r.Get("/types", func(http.ResponseWriter, *http.Request) {})
	r.MethodFunc("QUERY", "/types", func(http.ResponseWriter, *http.Request) {})
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/types", http.StatusOK},
		{"QUERY", "/types", http.StatusOK},
		{http.MethodPost, "/types", http.StatusMethodNotAllowed},
		{"PROPFIND", "/types", http.StatusMethodNotAllowed},
		{"PROPFIND", "/nothing", http.StatusNotFound},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))

			require.Equal(t, tc.want, w.Code)
		})
	}
}
