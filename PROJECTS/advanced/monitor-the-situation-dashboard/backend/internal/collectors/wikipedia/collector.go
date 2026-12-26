// ©AngelaMos | 2026
// collector.go

package wikipedia

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                = "wikipedia"
	defaultWikiInterval = 5 * time.Minute
)

type Fetcher interface {
	Fetch(ctx context.Context) (Response, error)
}

type Repository interface {
	StoreRevision(
		ctx context.Context,
		revID int64,
		headlines []Headline,
	) (changed []Headline, err error)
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
		cfg.Interval = defaultWikiInterval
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
	resp, err := c.cfg.Fetcher.Fetch(ctx)
	if err != nil {
		c.logger.Warn("wikipedia fetch", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}

	now := time.Now().UTC()
	changed, err := c.cfg.Repo.StoreRevision(
		ctx, resp.RevID, headlines(ParseEntries(resp.HTML), now))
	if err != nil {
		c.logger.Warn("wikipedia store", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	for _, headline := range changed {
		body, _ := json.Marshal(headline)
		c.cfg.Emitter.Emit(events.Event{
			Topic:     events.TopicWikipediaITN,
			Timestamp: now,
			Source:    Name,
			Payload:   json.RawMessage(body),
		})
	}
	c.cfg.State.RecordSuccess(ctx, Name, int64(len(changed)))
}

// The page lists the newest headline first and gives no times. So each one
// gets a time one millisecond before the one above it.
func headlines(entries []ITNEntry, now time.Time) []Headline {
	out := make([]Headline, 0, len(entries))
	for position, e := range entries {
		out = append(out, Headline{
			Slug:       e.ArticleSlug,
			Text:       e.Text,
			OccurredAt: now.Add(-time.Duration(position) * time.Millisecond),
		})
	}
	return out
}
