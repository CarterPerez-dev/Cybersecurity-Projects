/*
AngelaMos | 2026
logging.go

Middleware that traces every request and logs it when it is done

A line has the method, the path, the status, the size of the answer and the
time it took. From status 400 on it is a warning, from 500 on an error. The
writer that counts the bytes has Unwrap, because the WebSocket upgrade has to
reach the real one. If tracing is on, a request also has a span with its method
and its route, and the line has the ID of the trace. A traceparent header is
ignored, or any visitor could decide which requests are sent to the collector.

Key exports:
  Logger - The middleware

Connects to:
  request_id.go - GetRequestID() has the ID of the request
  telemetry.go - sets the global provider that the spans go to
  handler.go (ws) - upgrades connections through Unwrap()
  main.go - puts it in front of all routes
*/

package middleware

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
)

const tracerName = "github.com/carterperez-dev/monitor-the-situation/" +
	"backend/internal/middleware"

func Logger(baseLogger *slog.Logger) func(http.Handler) http.Handler {
	tracer := otel.Tracer(tracerName)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			ctx, span := tracer.Start(r.Context(), r.Method,
				trace.WithSpanKind(trace.SpanKindServer))
			defer span.End()

			reqLogger := baseLogger.With(
				slog.String("request_id", GetRequestID(ctx)),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.String("remote_addr", r.RemoteAddr),
			)
			if id := span.SpanContext(); id.IsValid() {
				reqLogger = reqLogger.With(
					slog.String("trace_id", id.TraceID().String()),
					slog.String("span_id", id.SpanID().String()),
				)
			}

			ww := &responseWriter{
				ResponseWriter: w,
				status:         http.StatusOK,
			}

			next.ServeHTTP(ww, r.WithContext(ctx))

			latency := time.Since(start)
			route := chi.RouteContext(ctx).RoutePattern()
			describeRequest(span, r.Method, route, ww.status)

			logLevel := slog.LevelInfo
			if ww.status >= 500 {
				logLevel = slog.LevelError
			} else if ww.status >= 400 {
				logLevel = slog.LevelWarn
			}

			reqLogger.Log(ctx, logLevel, "request completed",
				slog.Int("status", ww.status),
				slog.Int("bytes", ww.bytes),
				slog.Duration("latency", latency),
				slog.String("user_agent", r.UserAgent()),
			)
		})
	}
}

func describeRequest(span trace.Span, method, route string, status int) {
	span.SetName(strings.TrimSpace(method + " " + route))
	span.SetAttributes(
		semconv.HTTPRequestMethodKey.String(method),
		semconv.HTTPRoute(route),
		semconv.HTTPResponseStatusCode(status),
	)
	if status >= http.StatusInternalServerError {
		span.SetStatus(codes.Error, http.StatusText(status))
	}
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
