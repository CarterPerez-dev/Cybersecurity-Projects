/*
©AngelaMos | 2026
collector.go

Collector that announces when a theme spikes in the news

A poll counts the articles in the files of the last hour and a half that are
not counted yet, and announces each theme with a score above 3. Before that it
reads up to eight files that are missing from the day before, only to learn
what is usual. If there is no file for an hour, or no article about a theme
for a day, the poll has failed.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls GDELT
  Name - Name of the feed

Connects to:
  client.go - finds the newest file and counts the articles of each
  baseline.go - ZScore() and HasLost() judge the counts
  repo.go - stores the counts and the spikes
  main.go - creates and runs it
*/

package gdelt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                 = "gdelt"
	defaultGDELTInterval = quarterHour
	zScoreSpikeThreshold = 3.0
	idHashBytes          = 16

	newFilesPerPoll = 6
	maxFileAge      = 4 * quarterHour

	oldFilesPerPoll = 8
)

type Fetcher interface {
	NewestFile(ctx context.Context) (time.Time, error)
	CountArticles(
		ctx context.Context,
		file time.Time,
		themes []string,
	) (Count, error)
}

type Repository interface {
	Insert(ctx context.Context, row SpikeRow) (inserted bool, err error)
	CountsSince(ctx context.Context, since time.Time) (Counts, error)
	SaveCount(ctx context.Context, file time.Time, count Count) error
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
	Themes   []string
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
		cfg.Interval = defaultGDELTInterval
	}
	if len(cfg.Themes) == 0 {
		cfg.Themes = DefaultThemes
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
		c.logger.Warn("gdelt poll", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	c.cfg.State.RecordSuccess(ctx, Name, emitted)
}

func (c *Collector) poll(ctx context.Context) (int64, error) {
	newest, err := c.cfg.Fetcher.NewestFile(ctx)
	if err != nil {
		return 0, err
	}
	oldest := newest.Add(-(newFilesPerPoll - 1) * quarterHour)
	counts, err := c.cfg.Repo.CountsSince(
		ctx, oldest.Add(-baselineFiles*quarterHour))
	if err != nil {
		return 0, err
	}
	if err := c.fillBaseline(ctx, oldest, counts); err != nil {
		c.logger.Warn("gdelt baseline", "err", err)
	}

	var failed error
	emitted := int64(0)
	last := oldest.Add(-quarterHour)
	for file := oldest; !file.After(newest); file = file.Add(quarterHour) {
		if _, isCounted := counts[file]; !isCounted {
			n, err := c.readFile(ctx, file, counts)
			emitted += n
			if err != nil {
				c.logger.Warn("gdelt file", "file", file, "err", err)
				if !errors.Is(err, ErrMissing) {
					failed = err
				}
				continue
			}
		}
		last = file
	}
	if failed == nil && time.Since(last) > maxFileAge {
		failed = fmt.Errorf("gdelt: no file since %s",
			last.Format(time.RFC3339))
	}
	for _, theme := range c.cfg.Themes {
		if failed == nil && counts.HasLost(newest, theme) {
			failed = fmt.Errorf("gdelt: no article about %s in a day", theme)
		}
	}
	return emitted, failed
}

func (c *Collector) fillBaseline(
	ctx context.Context,
	before time.Time,
	counts Counts,
) error {
	left := oldFilesPerPoll
	for i := range baselineFiles {
		file := before.Add(-time.Duration(i+1) * quarterHour)
		if _, isCounted := counts[file]; isCounted {
			continue
		}
		if left == 0 {
			return nil
		}
		left--
		count, err := c.cfg.Fetcher.CountArticles(ctx, file, c.cfg.Themes)
		if err != nil {
			c.logger.Warn("gdelt file", "file", file, "err", err)
			if !errors.Is(err, ErrMissing) && !errors.Is(err, ErrBroken) {
				continue
			}
		}
		if err := c.cfg.Repo.SaveCount(ctx, file, count); err != nil {
			return err
		}
		counts[file] = count
	}
	return nil
}

func (c *Collector) readFile(
	ctx context.Context,
	file time.Time,
	counts Counts,
) (int64, error) {
	count, err := c.cfg.Fetcher.CountArticles(ctx, file, c.cfg.Themes)
	if err != nil {
		return 0, err
	}
	counts[file] = count
	emitted := int64(0)
	for _, theme := range c.cfg.Themes {
		z := counts.ZScore(file, theme)
		if z <= zScoreSpikeThreshold {
			continue
		}
		isNew, err := c.reportSpike(ctx, file, theme, count.Themes[theme], z)
		if err != nil {
			return emitted, err
		}
		if isNew {
			emitted++
		}
	}
	return emitted, c.cfg.Repo.SaveCount(ctx, file, count)
}

func (c *Collector) reportSpike(
	ctx context.Context,
	file time.Time,
	theme string,
	count int,
	z float64,
) (isNew bool, err error) {
	start := file.Add(-quarterHour)
	payload, err := json.Marshal(map[string]any{
		"theme":  theme,
		"time":   start,
		"count":  count,
		"zscore": z,
	})
	if err != nil {
		return false, fmt.Errorf("gdelt spike %s: %w", theme, err)
	}
	isNew, err = c.cfg.Repo.Insert(ctx, SpikeRow{
		ID:         spikeID(theme, start),
		Theme:      theme,
		OccurredAt: start,
		Headline: fmt.Sprintf(
			"Theme spike: %s (z=%.2f, count=%d)", theme, z, count),
		Payload: payload,
	})
	if err != nil || !isNew {
		return false, err
	}
	c.cfg.Emitter.Emit(events.Event{
		Topic:     events.TopicGDELTSpike,
		Timestamp: start,
		Source:    Name,
		Payload:   json.RawMessage(payload),
	})
	return true, nil
}

func spikeID(theme string, t time.Time) string {
	h := sha256.Sum256([]byte(theme + "|" + t.UTC().Format(time.RFC3339)))
	return hex.EncodeToString(h[:idHashBytes])
}
