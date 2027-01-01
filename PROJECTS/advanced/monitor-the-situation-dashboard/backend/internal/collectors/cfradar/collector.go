/*
©AngelaMos | 2026
collector.go

Collector for the outages and BGP hijacks that Cloudflare Radar reports

Every poll gives the outages to the tracker, stores the hijacks and announces
those that were not stored before. With a key for AbuseIPDB, a hijack also gets
the country and the provider of its first prefix. If a lookup fails, the rest of
the poll does without, and the next poll tries again. That leaves most of the
1,000 lookups that are free each day to the scan sources. The poll has failed if
one of its two halves fails, but the other half still counts.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls Radar
  EnrichedHijack, Enrichment - Payload of an event, and what AbuseIPDB adds
  Name - Name of the feed, and the source of its outages in the database

Connects to:
  client.go - fetches the outages and the hijacks
  repo.go - stores the hijacks and knows which ones are new
  tracker.go - stores the outages and announces when one begins or is over
  main.go - creates it if there is a token for Radar
*/

package cfradar

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"time"

	"github.com/lib/pq"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                       = "cfradar"
	defaultCollectorInterval   = 5 * time.Minute
	defaultCollectorConfidence = 7
)

type Fetcher interface {
	FetchOutages(ctx context.Context) ([]outage.Outage, error)
	FetchHijacks(ctx context.Context, minConfidence int) (HijackBody, error)
}

type OutageTracker interface {
	Track(
		ctx context.Context,
		outages []outage.Outage,
	) (announced int64, err error)
}

type Repository interface {
	UpsertHijack(ctx context.Context, h HijackRow) error
	KnownHijacks(
		ctx context.Context,
		ids []int64,
	) (isEnriched map[int64]bool, err error)
}

type Emitter interface {
	Emit(ev events.Event)
}

type StateRecorder interface {
	RecordSuccess(ctx context.Context, name string, eventCount int64)
	RecordError(ctx context.Context, name, errMsg string)
}

type Enricher interface {
	Lookup(ctx context.Context, ip string) (Enrichment, error)
}

type Enrichment struct {
	Country         string `json:"country,omitempty"`
	AbuseConfidence int    `json:"abuse_confidence,omitempty"`
	ISP             string `json:"isp,omitempty"`
	CheckedIP       string `json:"checked_ip,omitempty"`
}

type EnrichedHijack struct {
	HijackEvent
	Enrichment *Enrichment `json:"enrichment,omitempty"`
}

type CollectorConfig struct {
	Interval      time.Duration
	MinConfidence int
	Fetcher       Fetcher
	Outages       OutageTracker
	Repo          Repository
	Emitter       Emitter
	State         StateRecorder
	Enricher      Enricher
	Logger        *slog.Logger
}

type Collector struct {
	cfg             CollectorConfig
	logger          *slog.Logger
	isLookupFailing bool
}

func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.Interval <= 0 {
		cfg.Interval = defaultCollectorInterval
	}
	if cfg.MinConfidence <= 0 {
		cfg.MinConfidence = defaultCollectorConfidence
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Collector{cfg: cfg, logger: cfg.Logger}
}

func (c *Collector) Run(ctx context.Context) error {
	ticker := time.NewTicker(c.cfg.Interval)
	defer ticker.Stop()

	c.tick(ctx)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			c.tick(ctx)
		}
	}
}

func (c *Collector) tick(ctx context.Context) {
	emitted := int64(0)
	hadError := false

	if n, err := c.tickOutages(ctx); err != nil {
		c.logger.Warn("cfradar outages tick failed", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		hadError = true
	} else {
		emitted += n
	}

	if n, err := c.tickHijacks(ctx); err != nil {
		c.logger.Warn("cfradar hijacks tick failed", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		hadError = true
	} else {
		emitted += n
	}

	if !hadError {
		c.cfg.State.RecordSuccess(ctx, Name, emitted)
	}
}

func (c *Collector) tickOutages(ctx context.Context) (int64, error) {
	outages, err := c.cfg.Fetcher.FetchOutages(ctx)
	if err != nil {
		return 0, err
	}
	return c.cfg.Outages.Track(ctx, outages)
}

func (c *Collector) tickHijacks(ctx context.Context) (int64, error) {
	body, err := c.cfg.Fetcher.FetchHijacks(ctx, c.cfg.MinConfidence)
	if err != nil {
		return 0, err
	}

	ids := make([]int64, 0, len(body.Events))
	for _, e := range body.Events {
		ids = append(ids, e.ID)
	}

	known, err := c.cfg.Repo.KnownHijacks(ctx, ids)
	if err != nil {
		return 0, err
	}

	var failed, lookupErr error
	now := time.Now().UTC()
	emitted := int64(0)
	for _, e := range body.Events {
		enriched := EnrichedHijack{HijackEvent: e}
		isEnriched, isKnown := known[e.ID]
		if !isEnriched && lookupErr == nil {
			enriched.Enrichment, lookupErr = c.enrich(ctx, e)
		}
		rawBytes, _ := json.Marshal(enriched)
		raw := json.RawMessage(rawBytes)
		row := HijackRow{
			ID:          e.ID,
			DetectedAt:  e.DetectedAt,
			StartedAt:   e.StartedAt,
			DurationSec: e.DurationSec,
			Confidence:  e.Confidence,
			HijackerASN: e.HijackerASN,
			VictimASNs:  pq.Int64Array(e.VictimASNs),
			Prefixes:    e.Prefixes,
			Payload:     raw,
		}
		if uerr := c.cfg.Repo.UpsertHijack(ctx, row); uerr != nil {
			c.logger.Warn("upsert hijack", "id", e.ID, "err", uerr)
			failed = uerr
			continue
		}
		if isKnown {
			continue
		}
		c.cfg.Emitter.Emit(events.Event{
			Topic:     events.TopicBGPHijack,
			Timestamp: now,
			Source:    Name,
			Payload:   raw,
		})
		emitted++
	}
	if lookupErr != nil && !c.isLookupFailing {
		c.logger.Warn("hijack lookup failed, trying again at every poll",
			"err", lookupErr)
	}
	c.isLookupFailing = lookupErr != nil
	return emitted, failed
}

func (c *Collector) enrich(
	ctx context.Context,
	e HijackEvent,
) (*Enrichment, error) {
	if c.cfg.Enricher == nil || len(e.Prefixes) == 0 {
		return nil, nil
	}
	ip, ok := representativeIP(e.Prefixes[0])
	if !ok {
		return nil, nil
	}
	v, err := c.cfg.Enricher.Lookup(ctx, ip)
	if err != nil {
		return nil, err
	}
	return &Enrichment{
		Country:         v.Country,
		AbuseConfidence: v.AbuseConfidence,
		ISP:             v.ISP,
		CheckedIP:       ip,
	}, nil
}

func representativeIP(cidr string) (string, bool) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "", false
	}
	return p.Addr().String(), true
}
