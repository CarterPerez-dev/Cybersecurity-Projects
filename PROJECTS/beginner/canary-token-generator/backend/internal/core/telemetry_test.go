/*
©AngelaMos | 2026
telemetry_test.go

Tests that a span gets to the collector, if it should

The collector is a gRPC server on 127.0.0.1 that passes on the name of every
span. The span has to be there when Shutdown returns.

Tests:
  The endpoint can be host:port or a URL with http://
  The sample rate decides which share is sent, from none to all

Connects to:
  telemetry.go - the code under test
*/

package core_test

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
)

type spanNames struct {
	collectortrace.UnimplementedTraceServiceServer
	received chan string
}

func (s *spanNames) Export(
	_ context.Context,
	req *collectortrace.ExportTraceServiceRequest,
) (*collectortrace.ExportTraceServiceResponse, error) {
	for _, resource := range req.GetResourceSpans() {
		for _, scope := range resource.GetScopeSpans() {
			for _, span := range scope.GetSpans() {
				s.received <- span.GetName()
			}
		}
	}
	return &collectortrace.ExportTraceServiceResponse{}, nil
}

func startCollector(t *testing.T) (address string, received <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	spans := &spanNames{received: make(chan string, 1)}
	server := grpc.NewServer()
	collectortrace.RegisterTraceServiceServer(server, spans)
	go func() {
		if sErr := server.Serve(listener); sErr != nil {
			t.Logf("collector: %v", sErr)
		}
	}()
	t.Cleanup(server.Stop)
	return listener.Addr().String(), spans.received
}

func newTelemetry(
	t *testing.T,
	endpoint string,
	sampleRate float64,
) *core.Telemetry {
	t.Helper()
	previous := otel.GetTracerProvider()
	t.Cleanup(func() { otel.SetTracerProvider(previous) })
	telemetry, err := core.NewTelemetry(
		context.Background(),
		config.OtelConfig{
			Enabled:     true,
			Insecure:    true,
			Endpoint:    endpoint,
			ServiceName: "canary",
			SampleRate:  sampleRate,
		},
		config.AppConfig{},
	)
	require.NoError(t, err)
	return telemetry
}

func TestNewTelemetry_SendsTheShareOfTheSampleRate(t *testing.T) {
	const requests = 2000
	for rate, tolerance := range map[float64]float64{0: 0, 0.1: 100, 1: 0} {
		t.Run(fmt.Sprint(rate), func(t *testing.T) {
			telemetry := newTelemetry(t, "127.0.0.1:1", rate)
			sent := 0
			for range requests {
				_, span := otel.Tracer("test").Start(
					context.Background(), "a request",
				)
				if span.SpanContext().IsSampled() {
					sent++
				}
			}
			require.InDelta(t, rate*requests, sent, tolerance)
			require.NoError(t, telemetry.Shutdown(context.Background()))
		})
	}
}

func TestNewTelemetry_ExportsToEitherFormOfTheEndpoint(t *testing.T) {
	for _, scheme := range []string{"", "http://"} {
		t.Run(scheme+"host:port", func(t *testing.T) {
			address, received := startCollector(t)
			telemetry := newTelemetry(t, scheme+address, 1)

			_, span := otel.Tracer("test").Start(
				context.Background(), "a request",
			)
			span.End()

			require.NoError(t, telemetry.Shutdown(context.Background()))
			select {
			case name := <-received:
				require.Equal(t, "a request", name)
			default:
				t.Fatal("the span never reached the collector")
			}
		})
	}
}
