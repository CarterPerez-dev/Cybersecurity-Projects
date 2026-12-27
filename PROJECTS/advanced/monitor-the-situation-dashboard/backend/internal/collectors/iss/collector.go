// ©AngelaMos | 2026
// collector.go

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
	defaultPositionInterval = 10 * time.Second
	defaultTLEInterval      = 24 * time.Hour

	// The answer says for which second the position was computed, normally the
	// current one. The limit leaves room for a clock that is not exact.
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

func (c *Collector) Name() string { return Name }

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

// tickTLE returns the time until the next call. CelesTrak blocks clients that
// download an orbit again before it has changed or repeat a refused request.
func (c *Collector) tickTLE(ctx context.Context) time.Duration {
	wait, err := c.cfg.TLEStore.Reserve(ctx, c.cfg.TLEInterval)
	if err != nil {
		c.logger.Warn("iss tle reserve", "err", err)
		return c.cfg.TLEInterval
	}
	if wait > 0 {
		return wait
	}
	tle, err := c.cfg.Fetcher.FetchTLE(ctx)
	if err == nil {
		err = c.cfg.TLEStore.Save(ctx, tle)
	}
	if err != nil {
		c.logger.Warn("iss tle download", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
	}
	return c.cfg.TLEInterval
}
