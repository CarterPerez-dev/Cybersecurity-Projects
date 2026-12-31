/*
©AngelaMos | 2026
collector.go

Collector for the CVEs that CISA adds to the KEV catalog

Every hour it stores the catalog and announces the entries that are new. The
first catalog is stored without an event. If the catalog was released more than
30 days ago, the poll has failed, but its entries still count.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls the catalog
  Name - Name of the feed

Connects to:
  client.go - fetches the catalog
  repo.go - stores it and tells which entries are new
  entity.go (alerts) - has the default rule for every new entry
  main.go - creates and runs it
*/

package kev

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
	Name              = "kev"
	defaultKEVCadence = time.Hour
	maxCatalogAge     = 30 * 24 * time.Hour
	dateLayout        = "2006-01-02"
)

type Fetcher interface {
	FetchCatalog(ctx context.Context) (Catalog, error)
}

type Repository interface {
	Store(ctx context.Context, rows []Row) (added []string, err error)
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
		cfg.Interval = defaultKEVCadence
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
		c.logger.Warn("kev poll", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	c.cfg.State.RecordSuccess(ctx, Name, emitted)
}

func (c *Collector) poll(ctx context.Context) (int64, error) {
	cat, err := c.cfg.Fetcher.FetchCatalog(ctx)
	if err != nil {
		return 0, err
	}

	rows := make([]Row, 0, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		rows = append(rows, toRow(v))
	}
	added, err := c.cfg.Repo.Store(ctx, rows)
	if err != nil {
		return 0, err
	}

	now := time.Now().UTC()
	for _, row := range rows {
		if !slices.Contains(added, row.CveID) {
			continue
		}
		c.cfg.Emitter.Emit(events.Event{
			Topic:     events.TopicKEVAdded,
			Timestamp: now,
			Source:    Name,
			Payload:   row.Payload,
		})
	}
	if now.Sub(cat.DateReleased) > maxCatalogAge {
		err = fmt.Errorf("kev catalog: no release since %s",
			cat.DateReleased.Format(time.RFC3339))
	}
	return int64(len(added)), err
}

func toRow(v Vulnerability) Row {
	dateAdded, _ := time.Parse(dateLayout, v.DateAdded)
	var dueDate *time.Time
	if t, err := time.Parse(dateLayout, v.DueDate); err == nil {
		dueDate = &t
	}
	raw, _ := json.Marshal(v)
	return Row{
		CveID:             v.CveID,
		Vendor:            v.VendorProject,
		Product:           v.Product,
		VulnerabilityName: v.VulnerabilityName,
		DateAdded:         dateAdded,
		DueDate:           dueDate,
		RansomwareUse:     v.KnownRansomwareCampaignUse,
		Payload:           raw,
	}
}
