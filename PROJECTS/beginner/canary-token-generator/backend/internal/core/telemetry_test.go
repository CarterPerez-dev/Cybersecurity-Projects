/*
©AngelaMos | 2026
telemetry_test.go

Test that a span gets to the collector

The collector is a gRPC server on 127.0.0.1 that passes on the name of every
span. The span has to be there when Shutdown returns.

Tests:
  The endpoint can be host:port or a URL with http://

Connects to:
  telemetry.go - the code under test
*/

package core_test

import (
	"context"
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

func TestNewTelemetry_ExportsToEitherFormOfTheEndpoint(t *testing.T) {
	previous := otel.GetTracerProvider()
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	for _, scheme := range []string{"", "http://"} {
		t.Run(scheme+"host:port", func(t *testing.T) {
			address, received := startCollector(t)
			telemetry, err := core.NewTelemetry(
				context.Background(),
				config.OtelConfig{
					Enabled:     true,
					Insecure:    true,
					Endpoint:    scheme + address,
					ServiceName: "canary",
					SampleRate:  1,
				},
				config.AppConfig{},
			)
			require.NoError(t, err)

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
