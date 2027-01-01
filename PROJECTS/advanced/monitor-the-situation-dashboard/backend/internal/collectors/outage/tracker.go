/*
©AngelaMos | 2026
tracker.go

Stores the outages of a poll and announces when one begins or is over

The collectors look back for weeks. So an outage that is not stored yet is only
announced if it began in the last 24 hours. The end of a stored outage is always
announced. One that cannot be stored is not announced either, so the next poll
tries again.

Key exports:
  Tracker, NewTracker, TrackerConfig - Track() for what a poll has found, and
    Active() for the outages that are not over
  Repository, Emitter - Interfaces to the table and to the event bus

Connects to:
  collector.go - those of ioda and cfradar call Track()
  repo.go - is the Repository
  bus.go - is the Emitter
  main.go - creates the tracker for the feed that is in use
*/

package outage

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const newsAge = 24 * time.Hour

type Repository interface {
	Known(
		ctx context.Context,
		ids []string,
	) (hasEnded map[string]bool, err error)
	Active(ctx context.Context, since time.Time) ([]Outage, error)
	Upsert(ctx context.Context, o Outage) error
}

type Emitter interface {
	Emit(ev events.Event)
}

type TrackerConfig struct {
	Source  string
	Repo    Repository
	Emitter Emitter
	Logger  *slog.Logger
}

type Tracker struct {
	cfg    TrackerConfig
	logger *slog.Logger
}

func NewTracker(cfg TrackerConfig) *Tracker {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Tracker{cfg: cfg, logger: cfg.Logger}
}

func (t *Tracker) Active(
	ctx context.Context,
	since time.Time,
) ([]Outage, error) {
	return t.cfg.Repo.Active(ctx, since)
}

func (t *Tracker) Track(
	ctx context.Context,
	outages []Outage,
) (announced int64, err error) {
	ids := make([]string, 0, len(outages))
	for _, o := range outages {
		ids = append(ids, o.ID)
	}
	hasEnded, err := t.cfg.Repo.Known(ctx, ids)
	if err != nil {
		return 0, err
	}

	var failed error
	now := time.Now().UTC()
	for _, o := range outages {
		if err := t.cfg.Repo.Upsert(ctx, o); err != nil {
			t.logger.Warn("upsert outage", "id", o.ID, "err", err)
			failed = err
			continue
		}
		wasOver, known := hasEnded[o.ID]
		isNew := !known && now.Sub(o.StartDate) < newsAge
		isOver := known && !wasOver && o.EndDate != nil
		if !isNew && !isOver {
			continue
		}
		payload, _ := json.Marshal(o)
		t.cfg.Emitter.Emit(events.Event{
			Topic:     events.TopicInternetOutage,
			Timestamp: now,
			Source:    t.cfg.Source,
			Payload:   json.RawMessage(payload),
		})
		announced++
	}
	return announced, failed
}
