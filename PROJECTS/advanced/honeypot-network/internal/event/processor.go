/*
©AngelaMos | 2026
processor.go

Enriches events with a bounded pool of workers

Consumes events from the event bus and adds what is known about them:
the location by GeoIP and the MITRE ATT&CK techniques. The workers
finish once the bus is shut down and everything queued on it is
enriched, or when the context ends.

The bus hands the same event to every subscriber, so a worker enriches
its own copy. It goes to two more buses. The dashboard and the Redis
stream read the feed at their own pace, and Storage reads the records.
So a database that is slow or away holds up neither of the other two.
Captured files are part of the records only.
*/

package event

import (
	"context"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type GeoResolver interface {
	Resolve(ip string) (*types.GeoInfo, error)
}

type TechniqueDetector interface {
	Detect(ev *types.Event) []*types.MITREDetection
}

type Processor struct {
	workers  int
	feed     *Bus
	records  *Bus
	geo      GeoResolver
	detector TechniqueDetector
	logger   zerolog.Logger
	eventCh  <-chan *types.Event
}

func NewProcessor(
	workers int,
	bus *Bus,
	feed *Bus,
	records *Bus,
	geo GeoResolver,
	detector TechniqueDetector,
	logger zerolog.Logger,
) *Processor {
	return &Processor{
		workers:  workers,
		feed:     feed,
		records:  records,
		geo:      geo,
		detector: detector,
		logger:   logger,
		eventCh: bus.Subscribe(
			config.DefaultEventBusBuffer, config.TopicAll,
		),
	}
}

func (p *Processor) Start(ctx context.Context) error {
	return consume(ctx, p.workers, p.eventCh, p.process)
}

func consume(
	ctx context.Context,
	workers int,
	events <-chan *types.Event,
	handle func(ctx context.Context, ev *types.Event),
) error {
	g, ctx := errgroup.WithContext(ctx)

	for range workers {
		g.Go(func() error {
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
				case ev, ok := <-events:
					if !ok {
						return nil
					}
					handle(ctx, ev)
				}
			}
			return ctx.Err()
		})
	}

	return g.Wait()
}

func (p *Processor) process(_ context.Context, published *types.Event) {
	record := *published
	record.Tags = slices.Clone(published.Tags)
	record.ReceivedAt = time.Now().UTC()

	p.enrichGeo(&record)
	p.detectTechniques(&record)

	public := record
	public.File = nil
	p.feed.Publish(config.TopicAll, &public)
	p.records.Publish(config.TopicAll, &record)
}

func (p *Processor) enrichGeo(ev *types.Event) {
	if p.geo == nil {
		return
	}

	geo, err := p.geo.Resolve(ev.SourceIP)
	if err != nil {
		p.logger.Debug().
			Err(err).
			Str("ip", ev.SourceIP).
			Msg("geoip lookup failed")
		return
	}

	ev.Geo = geo
}

func (p *Processor) detectTechniques(ev *types.Event) {
	if p.detector == nil {
		return
	}

	ev.Detections = p.detector.Detect(ev)
	for _, d := range ev.Detections {
		ev.Tags = append(ev.Tags, d.TechniqueID)
	}
}
