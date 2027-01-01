/*
©AngelaMos | 2026
logging_test.go

Tests for the log line and the span of a request

Tests:
  A request has one span with its route, and its line has the ID of the trace
  A visitor cannot continue a trace of their own
  A line has the size of the answer and its status, which is 200 if nobody sets
    one. It is a warning if the client has made a mistake, and an error if the
    backend has failed
  Without tracing the line has no such ID

Connects to:
  logging.go - the code under test
*/

package middleware_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

const theAnswer = "the answer"

func logOf(t *testing.T, status int, path string) map[string]any {
	t.Helper()
	var logged bytes.Buffer
	router := chi.NewRouter()
	router.Use(middleware.Logger(
		slog.New(slog.NewJSONHandler(&logged, nil))))
	router.Get("/quakes/{id}",
		func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, trace.SpanFromContext(r.Context()).IsRecording(),
				trace.SpanContextFromContext(r.Context()).IsValid())
			if status != http.StatusOK {
				w.WriteHeader(status)
			}
			_, _ = io.WriteString(w, theAnswer)
		})
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("Traceparent",
		"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	require.Equal(t, status, w.Code)

	var line map[string]any
	require.NoError(t, json.Unmarshal(logged.Bytes(), &line))
	require.InDelta(t, len(theAnswer), line["bytes"], 0)
	return line
}

func TestLogger_TracesEveryRequest(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(recorder)))
	defer otel.SetTracerProvider(noop.NewTracerProvider())

	for i, tc := range []struct {
		path, name string
		status     int
		outcome    codes.Code
	}{
		{"/quakes/7", "GET /quakes/{id}", http.StatusOK, codes.Unset},
		{"/quakes/8", "GET /quakes/{id}", http.StatusNotFound, codes.Unset},
		{
			"/quakes/9", "GET /quakes/{id}",
			http.StatusInternalServerError, codes.Error,
		},
	} {
		line := logOf(t, tc.status, tc.path)
		require.Len(t, recorder.Ended(), i+1)
		span := recorder.Ended()[i]
		require.Equal(t, tc.name, span.Name())
		require.Equal(t, trace.SpanKindServer, span.SpanKind())
		require.Equal(t, tc.outcome, span.Status().Code)
		require.False(t, span.Parent().IsValid())
		attributes := map[string]any{}
		for _, attribute := range span.Attributes() {
			attributes[string(attribute.Key)] = attribute.Value.AsInterface()
		}
		require.Equal(t, map[string]any{
			"http.request.method":       http.MethodGet,
			"http.route":                "/quakes/{id}",
			"http.response.status_code": int64(tc.status),
		}, attributes)

		require.Equal(t, tc.path, line["path"])
		require.Equal(t,
			span.SpanContext().TraceID().String(), line["trace_id"])
		require.Equal(t,
			span.SpanContext().SpanID().String(), line["span_id"])
	}
}

func TestLogger_AFailureStandsOut(t *testing.T) {
	for status, level := range map[int]slog.Level{
		http.StatusOK:                  slog.LevelInfo,
		http.StatusPermanentRedirect:   slog.LevelInfo,
		http.StatusBadRequest:          slog.LevelWarn,
		http.StatusTooManyRequests:     slog.LevelWarn,
		http.StatusInternalServerError: slog.LevelError,
		http.StatusServiceUnavailable:  slog.LevelError,
	} {
		line := logOf(t, status, "/quakes/7")
		require.InDelta(t, status, line["status"], 0)
		require.Equal(t, level.String(), line["level"], status)
	}
}

func TestLogger_NamesNoTraceIfThereIsNone(t *testing.T) {
	line := logOf(t, http.StatusOK, "/quakes/7")
	require.InDelta(t, http.StatusOK, line["status"], 0)
	require.NotContains(t, line, "trace_id")
	require.NotContains(t, line, "span_id")
}
