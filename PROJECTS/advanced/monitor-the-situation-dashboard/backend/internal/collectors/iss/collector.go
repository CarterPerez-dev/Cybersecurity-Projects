/*
©AngelaMos | 2026
collector.go

Collector for the position and the orbit of the ISS

Every ten seconds it fetches the position and sends it as an event. If the
position is more than five minutes old, the poll has failed and nothing is sent.
Once a day it also downloads the orbital elements. Each download is reserved in
Redis first, so a restart does not repeat it. Without Redis there is none. The
orbit has a state of its own, so that a failed download can be seen until the
next one, although the position works.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls both services
  Name, OrbitName - Names of the two feeds

Connects to:
  client.go - fetches the position and the orbit
  tle_store.go - reserves the downloads and keeps the orbit
  main.go - creates and runs it
*/

package iss

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                    = "iss"
	OrbitName               = "iss_orbit"
	defaultPositionInterval = 10 * time.Second
	defaultTLEInterval      = 24 * time.Hour

	maxPositionAge = 5 * time.Minute
)

type Fetcher interface {
	FetchPosition(ctx context.Context) (Position, error)
	FetchTLE(ctx context.Context) (TLE, error)
}

type TLEStorer interface {
	Reserve(
		ctx context.Context,
		interval time.Duration,
	) (wait time.Duration, err error)
	Save(ctx context.Context, tle TLE) error
}

type Emitter interface {
	Emit(ev events.Event)
}

type StateRecorder interface {
	RecordSuccess(ctx context.Context, name string, eventCount int64)
	RecordError(ctx context.Context, name, errMsg string)
}

type CollectorConfig struct {
	PositionInterval time.Duration
	TLEInterval      time.Duration
	Fetcher          Fetcher
	TLEStore         TLEStorer
	Emitter          Emitter
	State            StateRecorder
	Logger           *slog.Logger
}

type Collector struct {
	cfg    CollectorConfig
	logger *slog.Logger
}

func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.PositionInterval <= 0 {
		cfg.PositionInterval = defaultPositionInterval
	}
	if cfg.TLEInterval <= 0 {
		cfg.TLEInterval = defaultTLEInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Collector{cfg: cfg, logger: cfg.Logger}
}

func (c *Collector) Run(ctx context.Context) error {
	pos := time.NewTicker(c.cfg.PositionInterval)
	defer pos.Stop()

	c.tickPosition(ctx)
	tle := time.NewTimer(c.tickTLE(ctx))
	defer tle.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-pos.C:
			c.tickPosition(ctx)
		case <-tle.C:
			tle.Reset(c.tickTLE(ctx))
		}
	}
}

func (c *Collector) tickPosition(ctx context.Context) {
	p, err := c.cfg.Fetcher.FetchPosition(ctx)
	at := time.Unix(p.Timestamp, 0).UTC()
	if err == nil && time.Since(at) > maxPositionAge {
		err = fmt.Errorf("iss position: none since %s",
			at.Format(time.RFC3339))
	}
	if err != nil {
		c.logger.Warn("iss position fetch", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	body, _ := json.Marshal(p)
	c.cfg.Emitter.Emit(events.Event{
		Topic:     events.TopicISSPosition,
		Timestamp: p.FetchedAt,
		Source:    Name,
		Payload:   json.RawMessage(body),
	})
	c.cfg.State.RecordSuccess(ctx, Name, 1)
}

func (c *Collector) tickTLE(ctx context.Context) time.Duration {
	wait, err := c.cfg.TLEStore.Reserve(ctx, c.cfg.TLEInterval)
	if err == nil && wait > 0 {
		return wait
	}
	if err == nil {
		err = c.downloadTLE(ctx)
	}
	if err != nil {
		c.logger.Warn("iss tle download", "err", err)
		c.cfg.State.RecordError(ctx, OrbitName, err.Error())
		return c.cfg.TLEInterval
	}
	c.cfg.State.RecordSuccess(ctx, OrbitName, 1)
	return c.cfg.TLEInterval
}

func (c *Collector) downloadTLE(ctx context.Context) error {
	tle, err := c.cfg.Fetcher.FetchTLE(ctx)
	if err != nil {
		return err
	}
	return c.cfg.TLEStore.Save(ctx, tle)
}
