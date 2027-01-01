/*
©AngelaMos | 2026
tracing_test.go

Tests for the spans, with a recorder in place of a collector

RequestID and Logger run after Tracing here, as in main.go. Each of them passes
on a copy of the request, and the span has to get the name of the route anyway.

Tests:
  The span is named after the route, and no attribute has the ID in the path
  A request that the caller skips has no span
  A traceparent header does not put the span into the trace of the visitor

Connects to:
  tracing.go - the code under test
  request_id.go, logging.go - the two in between
  logging_test.go - has secretRoutes()
*/

package middleware_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
)

func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	provider := otel.GetTracerProvider()
	propagator := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(provider)
		otel.SetTextMapPropagator(propagator)
	})
	spans := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(spans),
	))
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return spans
}

func tracedRouter() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Tracing(func(r *http.Request) bool {
		return r.URL.Path == "/healthz"
	}))
	r.Use(middleware.RequestID)
	r.Use(middleware.Logger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	r.HandleFunc("/healthz", func(http.ResponseWriter, *http.Request) {})
	r.Group(secretRoutes(func(http.ResponseWriter, *http.Request) {}))
	return r
}

func TestTracing_NamesTheSpanAfterTheRoute(t *testing.T) {
	spans := recordSpans(t)

	tracedRouter().ServeHTTP(
		httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/api/m/"+manageID, nil),
	)

	require.Len(t, spans.Ended(), 1)
	require.Equal(t, "GET /api/m/{link_id}", spans.Ended()[0].Name())
}

func TestTracing_SendsNoIDToTheCollector(t *testing.T) {
	for _, path := range []string{
		"/api/m/" + manageID,
		"/api/m/" + manageID + "/events",
		"/m/" + manageID,
		"/c/" + canaryID,
		"/k/" + canaryID + "/api/v1/pods",
	} {
		t.Run(path, func(t *testing.T) {
			spans := recordSpans(t)

			tracedRouter().ServeHTTP(
				httptest.NewRecorder(),
				httptest.NewRequest(http.MethodGet, path, nil),
			)

			require.Len(t, spans.Ended(), 1)
			require.NotEmpty(t, spans.Ended()[0].Attributes())
			for _, sent := range spans.Ended()[0].Attributes() {
				require.NotContains(t, sent.Value.Emit(), manageID)
				require.NotContains(t, sent.Value.Emit(), canaryID)
			}
		})
	}
}

func TestTracing_LeavesOutWhatTheCallerSkips(t *testing.T) {
	spans := recordSpans(t)

	tracedRouter().ServeHTTP(
		httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/healthz", nil),
	)

	require.Empty(t, spans.Ended())
}

func TestTracing_AVisitorCannotJoinATrace(t *testing.T) {
	const visitorsTrace = "0af7651916cd43dd8448eb211c80319c"
	spans := recordSpans(t)
	r := httptest.NewRequest(http.MethodGet, "/api/m/"+manageID, nil)
	r.Header.Set("traceparent", "00-"+visitorsTrace+"-b7ad6b7169203331-01")

	tracedRouter().ServeHTTP(httptest.NewRecorder(), r)

	require.Len(t, spans.Ended(), 1)
	span := spans.Ended()[0]
	require.NotEqual(t, visitorsTrace, span.SpanContext().TraceID().String())
	require.False(t, span.Parent().IsValid())
}
