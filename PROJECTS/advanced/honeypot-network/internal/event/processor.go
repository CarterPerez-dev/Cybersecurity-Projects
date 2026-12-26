/*
©AngelaMos | 2026
processor.go

Event processing pipeline with bounded worker pool

Consumes events from the event bus and runs them through an enrichment
pipeline: GeoIP resolution, MITRE ATT&CK technique detection, IOC
extraction, and persistence to PostgreSQL. Workers are managed via an
errgroup. They finish once the bus is shut down and everything queued
on it is stored, or when the context ends.

The bus hands the same event to every subscriber, so a worker enriches
its own copy and publishes that on the feed, a second bus from which
the dashboard and the Redis stream read at their own pace. Captured
files go to the store only.
*/

package event

import (
	"context"
	"encoding/json"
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

type Intelligence interface {
	Extract(ev *types.Event) []*types.IOC
	ToolFamily(ev *types.Event) string
}

type DataStore interface {
	InsertEvent(ctx context.Context, ev *types.Event) error
	InsertCredential(ctx context.Context, c *types.Credential) error
	InsertDetection(ctx context.Context, d *types.MITREDetection) error
	InsertFile(ctx context.Context, f *types.CapturedFile) error
	UpsertAttacker(ctx context.Context, a *types.Attacker) error
	UpsertIOCs(ctx context.Context, iocs []*types.IOC) error
}

type Processor struct {
	workers  int
	feed     *Bus
	store    DataStore
	geo      GeoResolver
	detector TechniqueDetector
	intel    Intelligence
	logger   zerolog.Logger
	eventCh  <-chan *types.Event
}

func NewProcessor(
	workers int,
	bus *Bus,
	feed *Bus,
	store DataStore,
	geo GeoResolver,
	detector TechniqueDetector,
	intel Intelligence,
	logger zerolog.Logger,
) *Processor {
	ch := bus.Subscribe(
		config.DefaultEventBusBuffer,
		config.TopicAll,
	)

	return &Processor{
		workers:  workers,
		feed:     feed,
		store:    store,
		geo:      geo,
		detector: detector,
		intel:    intel,
		logger:   logger,
		eventCh:  ch,
	}
}

func (p *Processor) Start(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)

	for range p.workers {
		g.Go(func() error {
			return p.work(ctx)
		})
	}

	return g.Wait()
}

func (p *Processor) work(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case ev, ok := <-p.eventCh:
			if !ok {
				return nil
			}
			p.process(ctx, ev)
		}
	}
}

func (p *Processor) process(
	ctx context.Context, published *types.Event,
) {
	ev := *published
	ev.File = nil
	ev.Tags = slices.Clone(published.Tags)
	ev.ReceivedAt = time.Now().UTC()

	p.enrichGeo(&ev)
	detections := p.detectTechniques(&ev)

	p.feed.Publish(config.TopicAll, &ev)
	p.persist(ctx, &ev, published.File, detections)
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

func (p *Processor) detectTechniques(
	ev *types.Event,
) []*types.MITREDetection {
	if p.detector == nil {
		return nil
	}

	detections := p.detector.Detect(ev)
	for _, d := range detections {
		ev.Tags = append(ev.Tags, d.TechniqueID)
	}
	return detections
}

func (p *Processor) persist(
	ctx context.Context,
	ev *types.Event,
	file *types.CapturedFile,
	detections []*types.MITREDetection,
) {
	if p.store == nil {
		return
	}

	p.report(ev, "event", p.store.InsertEvent(ctx, ev))

	for _, d := range detections {
		p.report(ev, "detection", p.store.InsertDetection(ctx, d))
	}

	if cred := extractCredential(ev); cred != nil {
		p.report(ev, "credential", p.store.InsertCredential(ctx, cred))
	}

	if file != nil {
		p.report(ev, "file", p.store.InsertFile(ctx, file))
	}

	attacker := buildAttacker(ev)
	if p.intel != nil {
		attacker.ToolFamily = p.intel.ToolFamily(ev)
		if iocs := p.intel.Extract(ev); len(iocs) > 0 {
			p.report(ev, "iocs", p.store.UpsertIOCs(ctx, iocs))
		}
	}
	p.report(ev, "attacker", p.store.UpsertAttacker(ctx, attacker))
}

func (p *Processor) report(ev *types.Event, record string, err error) {
	if err == nil {
		return
	}

	p.logger.Error().
		Err(err).
		Str("record", record).
		Str("event_id", ev.ID).
		Str("session_id", ev.SessionID).
		Msg("failed to persist")
}

func extractCredential(ev *types.Event) *types.Credential {
	if ev.EventType != types.EventLoginSuccess &&
		ev.EventType != types.EventLoginFailed {
		return nil
	}

	var login struct {
		Username   string  `json:"username"`
		Password   *string `json:"password"`
		PublicKey  string  `json:"public_key"`
		AuthMethod string  `json:"auth_method"`
	}
	if json.Unmarshal(ev.ServiceData, &login) != nil {
		return nil
	}
	return &types.Credential{
		SessionID:   ev.SessionID,
		Timestamp:   ev.Timestamp,
		ServiceType: ev.ServiceType,
		SourceIP:    ev.SourceIP,
		Username:    login.Username,
		Password:    login.Password,
		PublicKey:   login.PublicKey,
		AuthMethod:  login.AuthMethod,
		Success:     ev.EventType == types.EventLoginSuccess,
	}
}

func buildAttacker(ev *types.Event) *types.Attacker {
	a := &types.Attacker{
		IP:          ev.SourceIP,
		FirstSeen:   ev.Timestamp,
		LastSeen:    ev.Timestamp,
		TotalEvents: 1,
	}
	if ev.EventType.OpensSession() {
		a.TotalSessions = 1
	}
	if ev.Geo != nil {
		a.Geo = *ev.Geo
	}
	return a
}
