// ©AngelaMos | 2026
// collector.go

package ransomware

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
	Name = "ransomware"

	// The terms of ransomware.live call more frequent polls a breach.
	defaultRansomCadence = 30 * time.Minute

	// New victims are listed several times a day, so a feed without one for a
	// whole day is no longer updated.
	maxSilence = 24 * time.Hour
)

type Fetcher interface {
	FetchRecent(ctx context.Context) ([]Victim, error)
}

type Repository interface {
	Upsert(ctx context.Context, victim Victim) error
	KnownIDs(ctx context.Context, ids []string) (map[string]bool, error)
}

type Emitter interface {
	Emit(ev events.Event)
}

type StateRecorder interface {
	RecordSuccess(ctx context.Context, name string, eventCount int64)
	RecordError(ctx context.Context, name, errMsg string)
}

type Slot interface {
	Reserve(
		ctx context.Context,
		interval time.Duration,
	) (wait time.Duration, err error)
}

type CollectorConfig struct {
	Interval time.Duration
	Slot     Slot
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
		cfg.Interval = defaultRansomCadence
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Collector{cfg: cfg, logger: cfg.Logger}
}

func (c *Collector) Name() string { return Name }

func (c *Collector) Run(ctx context.Context) error {
	next := time.NewTimer(c.tick(ctx))
	defer next.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-next.C:
			next.Reset(c.tick(ctx))
		}
	}
}

func (c *Collector) tick(ctx context.Context) (untilNext time.Duration) {
	wait, err := c.cfg.Slot.Reserve(ctx, c.cfg.Interval)
	if err != nil {
		c.logger.Warn("ransomware slot", "err", err)
	}
	if wait > 0 {
		return wait
	}

	emitted, err := c.poll(ctx)
	if err != nil {
		c.logger.Warn("ransomware poll", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return c.cfg.Interval
	}
	c.cfg.State.RecordSuccess(ctx, Name, emitted)
	return c.cfg.Interval
}

func (c *Collector) poll(ctx context.Context) (int64, error) {
	victims, err := c.cfg.Fetcher.FetchRecent(ctx)
	if err != nil {
		return 0, err
	}
	// The snapshot keeps the last event, which has to be the newest victim.
	slices.SortStableFunc(victims, func(a, b Victim) int {
		return a.Discovered.Compare(b.Discovered)
	})

	ids := make([]string, 0, len(victims))
	for _, v := range victims {
		ids = append(ids, v.ID())
	}
	known, err := c.cfg.Repo.KnownIDs(ctx, ids)
	if err != nil {
		return 0, err
	}

	var failed error
	var newest time.Time
	now := time.Now().UTC()
	emitted := int64(0)
	for i, v := range victims {
		newest = v.Discovered
		if err := c.cfg.Repo.Upsert(ctx, v); err != nil {
			c.logger.Warn("ransomware upsert", "id", ids[i], "err", err)
			failed = err
			continue
		}
		if known[ids[i]] {
			continue
		}
		known[ids[i]] = true

		payload, _ := json.Marshal(v)
		c.cfg.Emitter.Emit(events.Event{
			Topic:     events.TopicRansomwareVictim,
			Timestamp: now,
			Source:    Name,
			Payload:   json.RawMessage(payload),
		})
		emitted++
	}
	if failed == nil && now.Sub(newest) > maxSilence {
		failed = fmt.Errorf("ransomware feed: no victim since %s",
			newest.Format(time.RFC3339))
	}
	return emitted, failed
}
