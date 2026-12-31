/*
©AngelaMos | 2026
anymethod.go

Brings requests with unusual methods to the routes that take every method

chi has a list of methods and answers all others with a 405, whatever the path.
A PROPFIND on a trigger URL would then not be recorded, so AnyMethod has chi
look for a TRACE route instead. The request keeps its own method. No route may
be for TRACE alone, because it would get these requests as well.

Connects to:
  server.go - runs it before chi looks for a route
  handler.go (token) - has the trigger routes, which take every method
*/

package middleware

import (
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
)

var routableMethods = []string{
	http.MethodConnect,
	http.MethodDelete,
	http.MethodGet,
	http.MethodHead,
	http.MethodOptions,
	http.MethodPatch,
	http.MethodPost,
	http.MethodPut,
	http.MethodTrace,
	"QUERY",
}

func AnyMethod(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(routableMethods, r.Method) {
			chi.RouteContext(r.Context()).RouteMethod = http.MethodTrace
		}
		next.ServeHTTP(w, r)
	})
}
