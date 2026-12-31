/*
©AngelaMos | 2026
collector.go

Collector that finds the countries that are offline

The list of IODA only says where to look. A poll reads the pings of every
country with a recent drop or an outage that is not over, and works out the
outages itself. A new one also needs a second signal. If the newest readings
for the United States are too old, IODA has stopped, and the poll fails.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls IODA
  Name - Name of the feed, and the source of its outages in the database

Connects to:
  client.go, drops.go - fetch the list and remove what IODA caused itself
  signal.go, confirm.go - find the outages in the pings and confirm them
  tracker.go - stores the outages, announces when one begins and when it ends
  main.go - creates it, unless there is a token for Cloudflare Radar
*/

package ioda

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
)

const (
	Name                = "ioda"
	defaultIODAInterval = 10 * time.Minute

	reach = 27 * 24 * time.Hour

	newsSpan = 24 * time.Hour

	maxOutageAge = 85 * 24 * time.Hour

	referenceCountry = "US"
	maxPingAge       = 2 * time.Hour
	maxSignalAge     = 3 * time.Hour
)

type Fetcher interface {
	FetchDrops(
		ctx context.Context,
		from, until time.Time,
		extension time.Duration,
	) ([]Drop, error)
	FetchReadings(
		ctx context.Context,
		signal Signal,
		country string,
		from, until time.Time,
	) ([]Reading, error)
}

type OutageTracker interface {
	Active(ctx context.Context, since time.Time) ([]outage.Outage, error)
	Track(
		ctx context.Context,
		outages []outage.Outage,
	) (announced int64, err error)
}

type StateRecorder interface {
	LastSuccess(ctx context.Context, name string) (time.Time, error)
	RecordSuccess(ctx context.Context, name string, eventCount int64)
	RecordError(ctx context.Context, name, errMsg string)
}

type CollectorConfig struct {
	Interval time.Duration
	Fetcher  Fetcher
	Outages  OutageTracker
	State    StateRecorder
	Logger   *slog.Logger
}

type Collector struct {
	cfg    CollectorConfig
	logger *slog.Logger

	readAt  map[string]time.Time
	lastRun time.Time
}

func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.Interval <= 0 {
		cfg.Interval = defaultIODAInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Collector{
		cfg: cfg, logger: cfg.Logger, readAt: map[string]time.Time{},
	}
}

func (c *Collector) Name() string { return Name }

func (c *Collector) Run(ctx context.Context) error {
	lastRun, err := c.cfg.State.LastSuccess(ctx, Name)
	if err != nil {
		c.logger.Warn("ioda last poll", "err", err)
	}
	c.lastRun = lastRun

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
	announced, err := c.poll(ctx)
	if err != nil {
		c.logger.Warn("ioda poll", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	c.cfg.State.RecordSuccess(ctx, Name, announced)
}

func (c *Collector) poll(ctx context.Context) (int64, error) {
	now := time.Now().UTC()
	if err := c.checkAge(ctx, Pings, maxPingAge, now); err != nil {
		return 0, err
	}
	countries, err := c.countriesToRead(ctx, now)
	if err != nil {
		return 0, err
	}

	incomplete := errors.Join(
		c.checkAge(ctx, Searches, maxSignalAge, now),
		c.checkAge(ctx, Routes, maxSignalAge, now),
	)
	failed := incomplete
	read, outages := []string{}, []outage.Outage{}
	for _, country := range slices.Sorted(maps.Keys(countries)) {
		w := countries[country]
		found, readErr := c.readCountry(ctx, country, w, now)
		if readErr != nil {
			c.logger.Warn("ioda signal", "country", country, "err", readErr)
			if !w.until.Before(now.Add(-maxSignalAge)) {
				failed = errors.Join(failed, readErr)
			}
			continue
		}
		read = append(read, country)
		outages = append(outages, found...)
	}
	slices.SortStableFunc(outages, func(a, b outage.Outage) int {
		return a.StartDate.Compare(b.StartDate)
	})
	announced, err := c.cfg.Outages.Track(ctx, outages)
	if err != nil {
		return announced, errors.Join(failed, err)
	}
	if incomplete == nil {
		for _, country := range read {
			c.readAt[country] = now
		}
	}
	return announced, failed
}

func (c *Collector) checkAge(
	ctx context.Context,
	signal Signal,
	maxAge time.Duration,
	now time.Time,
) error {
	readings, err := c.cfg.Fetcher.FetchReadings(
		ctx, signal, referenceCountry, now.Add(-2*maxAge), now)
	if err != nil {
		return err
	}
	if len(readings) == 0 || now.Sub(readings[len(readings)-1].At) > maxAge {
		return fmt.Errorf("ioda %s of %s: no reading in the last %s",
			signal, referenceCountry, maxAge)
	}
	return nil
}

func (c *Collector) readCountry(
	ctx context.Context,
	country string,
	w watch,
	now time.Time,
) ([]outage.Outage, error) {
	pings, err := c.cfg.Fetcher.FetchReadings(
		ctx, Pings, country, w.since.Add(-usualSpan), now)
	if err != nil {
		return nil, err
	}
	if len(pings) == 0 {
		return nil, fmt.Errorf("ioda %s of %s: no reading", Pings, country)
	}
	confirmed := []outage.Outage{}
	for _, o := range findOutages(country, pings, w.since, w.isDown) {
		isStored := w.isDown && o.StartDate.Equal(w.since)
		if !isStored {
			isReal, err := c.isConfirmed(ctx, country, o.StartDate, now)
			if err != nil {
				return nil, err
			}
			if !isReal {
				continue
			}
		}
		confirmed = append(confirmed, o)
	}
	return confirmed, nil
}

func (c *Collector) lastRead(country string) time.Time {
	if at, isRead := c.readAt[country]; isRead {
		return at
	}
	return c.lastRun
}

type watch struct {
	since, until time.Time
	isDown       bool
}

func (c *Collector) countriesToRead(
	ctx context.Context,
	now time.Time,
) (map[string]watch, error) {
	drops, err := c.cfg.Fetcher.FetchDrops(
		ctx, now.Add(-reach), now, maxOutageAge-reach)
	if err != nil {
		return nil, err
	}
	news, err := c.cfg.Fetcher.FetchDrops(ctx, now.Add(-newsSpan), now, 0)
	if err != nil {
		return nil, err
	}
	active, err := c.cfg.Outages.Active(ctx, now.Add(-maxOutageAge))
	if err != nil {
		return nil, err
	}

	countries := map[string]watch{}
	for _, d := range slices.Concat(
		withoutFailures(drops), withoutFailures(news),
	) {
		w, isWatched := countries[d.Country]
		if !isWatched || d.Start.Before(w.since) {
			w.since = d.Start
		}
		if d.End.After(w.until) {
			w.until = d.End
		}
		countries[d.Country] = w
	}
	maps.DeleteFunc(countries, func(country string, w watch) bool {
		return w.until.Before(c.lastRead(country).Add(-maxSignalAge))
	})
	for _, o := range active {
		for _, country := range o.Locations {
			countries[country] = watch{
				since: o.StartDate, until: now, isDown: true,
			}
		}
	}
	return countries, nil
}
