// ©AngelaMos | 2026
// tracker.go

package outage

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

// The sources go back weeks to see how long outages end. One that began earlier
// than this is stored without an announcement.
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

// Tracker follows the outages of a source from one poll to the next.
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

// Track stores the outages of a poll and announces those that are new or over.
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
