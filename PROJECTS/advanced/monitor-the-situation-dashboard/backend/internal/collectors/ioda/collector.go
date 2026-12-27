// ©AngelaMos | 2026
// collector.go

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

	// The list of IODA goes back 28 days at most.
	reach = 27 * 24 * time.Hour

	newsSpan = 24 * time.Hour

	// A signal goes back 100 days at most, and what was usual before the outage
	// has to be in there as well.
	maxOutageAge = 85 * 24 * time.Hour

	// IODA also answers with status 200 when it has stopped measuring. For this
	// country it always has a reading. The newest ping is usually a quarter of
	// an hour old, and the newest reading of the searches up to two hours.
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

	// When the signals of each country were last read, or of all of them before
	// the backend was started. A country without an answer must not make every
	// poll read the others from the beginning.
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

	// While the searches or the routes stand still, an outage can lack its
	// confirmation. So the next poll reads the countries again.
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
			// The feed works without the signal of a drop from weeks ago.
			if !w.until.Before(now.Add(-maxSignalAge)) {
				failed = errors.Join(failed, readErr)
			}
			continue
		}
		read = append(read, country)
		outages = append(outages, found...)
	}
	// The snapshot keeps the last event, which has to be the newest outage.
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

// readCountry returns the outages of a country that another signal confirms. The
// one that is stored already does not need it again.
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

// watch says what to look for in the signal of a country: outages that began at
// since or later, and the end of the one that began at since if it isDown.
//
// The drops on the list go on from since to until. One that comes later can be a
// part of the same outage, so the search always begins with the first.
type watch struct {
	since, until time.Time
	isDown       bool
}

// countriesToRead takes the countries where IODA has seen a drop since their
// signal was last read, and those with an outage that is stored as active. IODA
// takes a drop off its list after two weeks, even if the networks are not back.
func (c *Collector) countriesToRead(
	ctx context.Context,
	now time.Time,
) (map[string]watch, error) {
	drops, err := c.cfg.Fetcher.FetchDrops(
		ctx, now.Add(-reach), now, maxOutageAge-reach)
	if err != nil {
		return nil, err
	}
	// An entry that stays open hides later drops from every list that has it.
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
