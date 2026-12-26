// ©AngelaMos | 2026
// tracing.go

package middleware

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// Tracing goes first in the chain, because Logger adds the trace ID to its
// lines. The middleware in between hands chi a copy of the request, so the
// route has to be written back for otelhttp to name the span after it
func Tracing(skip func(*http.Request) bool) func(http.Handler) http.Handler {
	trace := otelhttp.NewMiddleware(
		"",
		otelhttp.WithFilter(func(r *http.Request) bool { return !skip(r) }),
		otelhttp.WithPublicEndpointFn(
			func(*http.Request) bool { return true },
		),
	)
	return func(next http.Handler) http.Handler {
		return trace(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r)
				r.Pattern = chi.RouteContext(r.Context()).RoutePattern()
			},
		))
	}
}
