/*
©AngelaMos | 2026
collector.go

Collector for the headlines in the news box of Wikipedia

Every five minutes it stores the current revision of the box and announces the
headlines that are new or have another text. A box without a headline fails
the poll. So does one that nobody has edited for a week, but its headlines
still count.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls the box
  Name - Name of the feed

Connects to:
  client.go - fetches the box and the time of its last edit
  parser.go - ParseEntries() finds the headlines
  repo.go - StoreRevision() tells which headlines have changed
  main.go - creates and runs it
*/

package wikipedia

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                = "wikipedia"
	defaultWikiInterval = 5 * time.Minute
	maxPageAge          = 7 * 24 * time.Hour
)

type Fetcher interface {
	Fetch(ctx context.Context) (Response, error)
	FetchEditTime(ctx context.Context, revID int64) (time.Time, error)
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
	emitted, err := c.poll(ctx)
	if err != nil {
		c.logger.Warn("wikipedia poll", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	c.cfg.State.RecordSuccess(ctx, Name, emitted)
}

func (c *Collector) poll(ctx context.Context) (int64, error) {
	now := time.Now().UTC()
	resp, err := c.cfg.Fetcher.Fetch(ctx)
	if err != nil {
		return 0, err
	}
	entries := ParseEntries(resp.HTML)
	if len(entries) == 0 {
		return 0, fmt.Errorf("wiki revision %d: no headlines", resp.RevID)
	}
	changed, err := c.cfg.Repo.StoreRevision(
		ctx, resp.RevID, headlines(entries, now))
	if err != nil {
		return 0, err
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
	return int64(len(changed)), c.checkAge(ctx, resp.RevID, now)
}

func (c *Collector) checkAge(
	ctx context.Context,
	revID int64,
	now time.Time,
) error {
	editedAt, err := c.cfg.Fetcher.FetchEditTime(ctx, revID)
	if err != nil {
		return err
	}
	if now.Sub(editedAt) > maxPageAge {
		return fmt.Errorf("wiki revision %d: no edit since %s",
			revID, editedAt.UTC().Format(time.RFC3339))
	}
	return nil
}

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
