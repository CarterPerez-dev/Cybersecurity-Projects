/*
©AngelaMos | 2026
telemetry_test.go

Tests for the spans that reach a collector of traces

collector takes the place of one. It accepts every call over gRPC and keeps the
names of the methods, without a look at the messages.

Tests:
  A span arrives, whether the address has a scheme or not
  An address with https hears nothing but TLS
  With a sample rate of 0 none does

Connects to:
  telemetry.go - the code under test
  config.go - OtelConfig reads both forms of the address
*/

package core_test

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

type untouched struct{}

func (untouched) Name() string { return "proto" }

func (untouched) Marshal(any) ([]byte, error) { return nil, nil }

func (untouched) Unmarshal([]byte, any) error { return nil }

type collector struct {
	address string
	mu      sync.Mutex
	calls   []string
}

func (c *collector) accept(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	c.mu.Lock()
	c.calls = append(c.calls, method)
	c.mu.Unlock()
	if err := stream.RecvMsg(nil); err != nil {
		return err
	}
	return stream.SendMsg(nil)
}

func (c *collector) Calls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func startCollector(t *testing.T) *collector {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	c := &collector{address: listener.Addr().String()}
	server := grpc.NewServer(
		grpc.UnknownServiceHandler(c.accept),
		grpc.ForceServerCodec(untouched{}),
	)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return c
}

func sendSpan(t *testing.T, endpoint string, rate float64) {
	t.Helper()
	telemetry, err := core.NewTelemetry(t.Context(), config.OtelConfig{
		Enabled: true, Endpoint: endpoint, Insecure: true, SampleRate: rate,
	}, config.AppConfig{})
	require.NoError(t, err)
	defer otel.SetTracerProvider(noop.NewTracerProvider())
	_, span := otel.Tracer("test").Start(t.Context(), "request")
	span.End()
	require.NoError(t, telemetry.Shutdown(t.Context()))
}

func TestTelemetry_ASpanReachesTheCollector(t *testing.T) {
	for _, scheme := range []string{"", "http://"} {
		collector := startCollector(t)
		sendSpan(t, scheme+collector.address, 1)
		require.Equal(t, []string{
			"/opentelemetry.proto.collector.trace.v1.TraceService/Export",
		}, collector.Calls(), "scheme %q", scheme)
	}
}

func TestTelemetry_TalksToAnHTTPSAddressOnlyInTLS(t *testing.T) {
	const handshake = 0x16
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	telemetry, err := core.NewTelemetry(t.Context(), config.OtelConfig{
		Endpoint: "https://" + listener.Addr().String(), SampleRate: 1,
	}, config.AppConfig{})
	require.NoError(t, err)
	defer otel.SetTracerProvider(noop.NewTracerProvider())
	_, span := otel.Tracer("test").Start(t.Context(), "request")
	span.End()

	ctx, giveUp := context.WithCancel(t.Context())
	var export sync.WaitGroup
	export.Go(func() {
		_ = telemetry.Shutdown(ctx)
		_ = listener.Close()
	})
	conn, err := listener.Accept()
	require.NoError(t, err)
	defer conn.Close()
	first := make([]byte, 1)
	_, err = io.ReadFull(conn, first)
	require.NoError(t, err)
	require.EqualValues(t, handshake, first[0])
	giveUp()
	export.Wait()
}

func TestTelemetry_ARateOfZeroSendsNothing(t *testing.T) {
	collector := startCollector(t)
	for range 100 {
		sendSpan(t, collector.address, 0)
	}
	require.Empty(t, collector.Calls())
}
