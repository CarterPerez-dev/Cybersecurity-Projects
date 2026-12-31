/*
©AngelaMos | 2026
collector.go

Collector for the earthquakes of the last day

Every minute it stores the quakes in the feed of USGS, and announces those that
are new or have another magnitude. Two quakes that turn out to be one become
one row. If USGS has not updated the feed for 15 minutes, the poll has failed,
but its quakes still count.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls the feed
  Name - Name of the feed

Connects to:
  client.go - fetches the feed and knows every ID of a quake
  repo.go - stores the quakes and tells whether a magnitude is new
  entity.go (alerts) - has the default rule for quakes of M6.5 and more
  main.go - creates and runs it
*/

package usgs

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                 = "usgs"
	defaultUSGSInterval  = time.Minute
	defaultLogPlaceLimit = 64

	maxFeedAge = 15 * time.Minute
)

type Fetcher interface {
	Fetch(ctx context.Context) (Feed, error)
}

type Repository interface {
	KnownIDs(ctx context.Context, ids []string) (map[string]bool, error)
	DeleteAllBut(ctx context.Context, kept string, ids []string) error
	Upsert(ctx context.Context, row Row) (changed bool, err error)
}

type Emitter interface {
	Emit(ev events.Event)
}

type StateRecorder interface {
	RecordSuccess(ctx context.Context, name string, eventCount int64)
	RecordError(ctx context.Context, name, errMsg string)
}

type CollectorConfig struct {
	Interval time.Duration
	Fetcher  Fetcher
	Repo     Repository
	Emitter  Emitter
	State    StateRecorder
	Logger   *slog.Logger
}

type Collector struct {
	cfg    CollectorConfig
	logger *slog.Logger
}

func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.Interval <= 0 {
		cfg.Interval = defaultUSGSInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Collector{cfg: cfg, logger: cfg.Logger}
}

func (c *Collector) Name() string { return Name }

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
	emitted, err := c.poll(ctx)
	if err != nil {
		c.logger.Warn("usgs poll", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	c.cfg.State.RecordSuccess(ctx, Name, emitted)
}

func (c *Collector) poll(ctx context.Context) (int64, error) {
	feed, err := c.cfg.Fetcher.Fetch(ctx)
	if err != nil {
		return 0, err
	}
	ids := make([]string, 0, len(feed.Features))
	for _, f := range feed.Features {
		ids = append(ids, f.AllIDs()...)
	}
	known, err := c.cfg.Repo.KnownIDs(ctx, ids)
	if err != nil {
		return 0, err
	}

	var failed error
	emitted := int64(0)
	now := time.Now().UTC()
	for _, f := range feed.Features {
		payload, changed, err := c.store(ctx, f, known)
		if err != nil {
			c.logger.Warn("usgs store", "id", f.ID, "err", err)
			failed = err
			continue
		}
		if !changed {
			continue
		}
		c.cfg.Emitter.Emit(events.Event{
			Topic:     events.TopicEarthquake,
			Timestamp: now,
			Source:    Name,
			Payload:   payload,
		})
		emitted++
	}
	updated := feed.Metadata.GeneratedAt()
	if failed == nil && now.Sub(updated) > maxFeedAge {
		failed = fmt.Errorf("usgs feed: no update since %s",
			updated.Format(time.RFC3339))
	}
	return emitted, failed
}

func (c *Collector) store(
	ctx context.Context,
	f Feature,
	known map[string]bool,
) (payload json.RawMessage, changed bool, err error) {
	stored := slices.DeleteFunc(f.AllIDs(), func(id string) bool {
		return !known[id]
	})
	if len(stored) > 0 && !known[f.ID] {
		f.ID = stored[0]
	}
	if len(stored) > 1 {
		err = c.cfg.Repo.DeleteAllBut(ctx, f.ID, stored)
		if err != nil {
			return nil, false, err
		}
	}

	payload, err = json.Marshal(f)
	if err != nil {
		return nil, false, err
	}
	changed, err = c.cfg.Repo.Upsert(ctx, Row{
		ID:         f.ID,
		OccurredAt: f.Properties.OccurredAt(),
		Mag:        *f.Properties.Mag,
		Place:      f.Properties.Place,
		GeomLon:    f.Geometry.Coordinates[0],
		GeomLat:    f.Geometry.Coordinates[1],
		DepthKm:    f.Geometry.Coordinates[2],
		Payload:    payload,
	})
	return payload, changed, err
}
