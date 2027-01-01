/*
©AngelaMos | 2026
logging.go

One log line per request, and a logger for whatever handles the request

The line comes when the request is done, as an error for a 5xx and as a warning
for a 4xx. It names the route, such as /api/m/{link_id}, and never the path, not
even if there is no route for it. A path can hold a manage ID, and whoever reads
one can delete the token. remote_addr is whoever has connected, so behind nginx
it is always nginx. If the request is traced, the line has the IDs of the trace
and the span.

Key exports:
  Logger - The middleware
  GetLogger - The logger of a request, which adds its request ID to each line

Connects to:
  main.go (canary) - mounts it
  request_id.go, tracing.go - make the IDs of requests and traces
  recovery.go, tracing.go - name the route with routeOf() as well
  turnstile.go - logs with GetLogger()
  nginx.prod.conf - keeps the same IDs out of the log of nginx
*/

package middleware

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/otel/trace"
)

type loggerKey struct{}

func Logger(baseLogger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			requestID := GetRequestID(r.Context())

			reqLogger := baseLogger.With(
				slog.String("request_id", requestID),
				slog.String("method", r.Method),
				slog.String("remote_addr", r.RemoteAddr),
			)

			if span := trace.SpanFromContext(r.Context()); span.SpanContext().
				IsValid() {
				reqLogger = reqLogger.With(
					slog.String(
						"trace_id",
						span.SpanContext().TraceID().String(),
					),
					slog.String(
						"span_id",
						span.SpanContext().SpanID().String(),
					),
				)
			}

			ctx := context.WithValue(r.Context(), loggerKey{}, reqLogger)

			ww := &responseWriter{
				ResponseWriter: w,
				status:         http.StatusOK,
			}

			next.ServeHTTP(ww, r.WithContext(ctx))

			latency := time.Since(start)

			logLevel := slog.LevelInfo
			if ww.status >= 500 {
				logLevel = slog.LevelError
			} else if ww.status >= 400 {
				logLevel = slog.LevelWarn
			}

			reqLogger.Log(r.Context(), logLevel, "request completed",
				slog.String("route", routeOf(r)),
				slog.Int("status", ww.status),
				slog.Int("bytes", ww.bytes),
				slog.Duration("latency", latency),
				slog.String("user_agent", r.UserAgent()),
			)
		})
	}
}

func routeOf(r *http.Request) string {
	return chi.RouteContext(r.Context()).RoutePattern()
}

func GetLogger(ctx context.Context) *slog.Logger {
	if logger, ok := ctx.Value(loggerKey{}).(*slog.Logger); ok {
		return logger
	}
	return slog.Default()
}

type responseWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	n, err := rw.ResponseWriter.Write(b)
	rw.bytes += n
	return n, err
}

func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}
