/*
AngelaMos | 2026
telemetry.go

Sets up tracing with OpenTelemetry

NewTelemetry becomes the global provider, so whoever starts a span needs no
reference to it. It sends the spans over gRPC to the endpoint in the
configuration, by default for a tenth of the traces. With a rate of 0 it sends
none.

Key exports:
  Telemetry, NewTelemetry - The provider of the spans, with Shutdown()

Connects to:
  config.go - OtelConfig has the endpoint, the name and the sample rate
  logging.go - starts a span for every request
  main.go - creates it if otel.enabled is set, and shuts it down at the end
*/

package core

import (
	"context"
	"fmt"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
)

const exportTimeout = 5 * time.Second

type Telemetry struct {
	provider *sdktrace.TracerProvider
}

func NewTelemetry(
	ctx context.Context,
	otelCfg config.OtelConfig,
	appCfg config.AppConfig,
) (*Telemetry, error) {
	address, isEncrypted, err := otelCfg.Target()
	if err != nil {
		return nil, err
	}
	transport := insecure.NewCredentials()
	if isEncrypted {
		transport = credentials.NewClientTLSFromCert(nil, "")
	}
	exporter, err := otlptracegrpc.New(ctx,
		otlptracegrpc.WithEndpoint(address),
		otlptracegrpc.WithTLSCredentials(transport),
		otlptracegrpc.WithTimeout(exportTimeout),
	)
	if err != nil {
		return nil, fmt.Errorf("create otlp exporter: %w", err)
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(otelCfg.ServiceName),
			semconv.ServiceVersion(appCfg.Version),
			attribute.String("environment", appCfg.Environment),
		),
		resource.WithHost(),
		resource.WithProcess(),
	)
	if err != nil {
		return nil, fmt.Errorf("create resource: %w", err)
	}

	provider := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter,
			sdktrace.WithBatchTimeout(5*time.Second),
			sdktrace.WithMaxExportBatchSize(512),
		),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(
			sdktrace.TraceIDRatioBased(otelCfg.SampleRate),
		)),
	)
	otel.SetTracerProvider(provider)
	return &Telemetry{provider: provider}, nil
}

func (t *Telemetry) Shutdown(ctx context.Context) error {
	shutdownCtx, cancel := context.WithTimeout(ctx, exportTimeout)
	defer cancel()

	if err := t.provider.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown tracer provider: %w", err)
	}

	return nil
}
