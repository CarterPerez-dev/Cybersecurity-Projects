/*
©AngelaMos | 2026
tracing.go

Makes one OpenTelemetry span per request, named after its route

A name is GET /c/{id}, for example. With the path in it, every token would have
a name of its own. chi finds the route on the way to the handler, so the span
gets its name at the end. The route then also takes the place of the path that
otelhttp has put into url.path, because whoever sees a manage ID can delete the
token. A traceparent header from a visitor becomes a link in the span and never
its parent.

Connects to:
  main.go (canary) - mounts it, and skips the health checks
  logging.go - puts the trace ID into its lines, and has routeOf()
  telemetry.go - sends the spans to the collector
*/

package middleware

import (
	"net/http"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
)

func Tracing(skip func(*http.Request) bool) func(http.Handler) http.Handler {
	traced := otelhttp.NewMiddleware(
		"",
		otelhttp.WithFilter(func(r *http.Request) bool { return !skip(r) }),
		otelhttp.WithPublicEndpointFn(
			func(*http.Request) bool { return true },
		),
	)
	return func(next http.Handler) http.Handler {
		return traced(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r)
				r.Pattern = routeOf(r)
				trace.SpanFromContext(r.Context()).
					SetAttributes(semconv.URLPath(r.Pattern))
			},
		))
	}
}
