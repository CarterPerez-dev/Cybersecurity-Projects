/*
©AngelaMos | 2026
collector.go

Collector for the CVEs of NVD and their EPSS scores

Every poll reads what NVD has changed since the newest change in the database,
so a failed poll or a restart leaves no gap. The scores of all CVEs from the
last 30 days are looked up again every six hours. An event goes out when a CVE
is new, gets another CVSS score, or rises to an EPSS percentile of 0.95.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls NVD and refreshes the scores
  Name, AlertPercentile - Name of the feed, and the percentile that is news

Connects to:
  nvd_client.go, epss_client.go - fetch the CVEs and their scores
  repo.go - stores both and knows how a CVE was rated before
  entity.go (alerts) - has the default rule for these events
  main.go - creates and runs it
*/

package cve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                = "cve"
	defaultCVEInterval  = 5 * time.Minute
	defaultEPSSInterval = 6 * time.Hour
	recentAge           = 30 * 24 * time.Hour

	maxSilence    = 24 * time.Hour
	firstWindow   = 24 * time.Hour
	windowOverlap = time.Minute
	maxWindow     = 7 * 24 * time.Hour

	AlertPercentile = 0.95
)

type NVDFetcher interface {
	Fetch(ctx context.Context, start, end time.Time) (NVDResponse, error)
}

type EPSSFetcher interface {
	LookupBatch(
		ctx context.Context,
		cveIDs []string,
	) (map[string]EPSSScore, error)
}

type Repository interface {
	NewestChange(ctx context.Context, fallback time.Time) (time.Time, error)
	Upsert(ctx context.Context, row Row) (Row, *Rating, error)
	PublishedSince(ctx context.Context, since time.Time) ([]string, error)
	UpdateEPSS(
		ctx context.Context,
		scores map[string]EPSSScore,
		threshold float64,
	) ([]Row, error)
}

type Emitter interface {
	Emit(ev events.Event)
}

type StateRecorder interface {
	RecordSuccess(ctx context.Context, name string, eventCount int64)
	RecordError(ctx context.Context, name, errMsg string)
}

type CollectorConfig struct {
	Interval     time.Duration
	EPSSInterval time.Duration
	NVD          NVDFetcher
	EPSS         EPSSFetcher
	Repo         Repository
	Emitter      Emitter
	State        StateRecorder
	Logger       *slog.Logger
}

type Collector struct {
	cfg    CollectorConfig
	logger *slog.Logger

	scores sync.Mutex

	refreshErr atomic.Pointer[error]
}

func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.Interval <= 0 {
		cfg.Interval = defaultCVEInterval
	}
	if cfg.EPSSInterval <= 0 {
		cfg.EPSSInterval = defaultEPSSInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Collector{cfg: cfg, logger: cfg.Logger}
}

func (c *Collector) Name() string { return Name }

func (c *Collector) Run(ctx context.Context) error {
	var refresh sync.WaitGroup
	refresh.Go(func() { c.keepScoresFresh(ctx) })
	defer refresh.Wait()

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
	if refreshErr := c.refreshErr.Load(); refreshErr != nil {
		err = errors.Join(err, *refreshErr)
	}
	if err != nil {
		c.logger.Warn("cve poll", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	c.cfg.State.RecordSuccess(ctx, Name, emitted)
}

func (c *Collector) poll(ctx context.Context) (int64, error) {
	now := time.Now().UTC()
	newest, err := c.cfg.Repo.NewestChange(ctx, now.Add(-firstWindow))
	if err != nil {
		return 0, err
	}
	var scoresErr error
	emitted := int64(0)
	for start := newest.Add(-windowOverlap); start.Before(now); {
		end := start.Add(maxWindow)
		if end.After(now) {
			end = now
		}
		n, lookupErr, err := c.readWindow(ctx, start, end)
		emitted += n
		scoresErr = errors.Join(scoresErr, lookupErr)
		if err != nil {
			return emitted, errors.Join(scoresErr, err)
		}
		start = end
	}
	return emitted, errors.Join(scoresErr, c.checkSilence(ctx, now))
}

func (c *Collector) checkSilence(ctx context.Context, now time.Time) error {
	newest, err := c.cfg.Repo.NewestChange(ctx, time.Time{})
	if err != nil {
		return err
	}
	if now.Sub(newest) > maxSilence {
		return fmt.Errorf("nvd: no change since %s",
			newest.UTC().Format(time.RFC3339))
	}
	return nil
}

func (c *Collector) readWindow(
	ctx context.Context,
	start, end time.Time,
) (emitted int64, lookupErr, err error) {
	resp, err := c.cfg.NVD.Fetch(ctx, start, end)
	if err != nil {
		return 0, nil, err
	}

	ids := make([]string, 0, len(resp.Vulnerabilities))
	rows := make([]Row, 0, len(resp.Vulnerabilities))
	for _, v := range resp.Vulnerabilities {
		score, severity := v.PrimarySeverity()
		raw, _ := json.Marshal(v)
		row := Row{
			CveID:        v.CVE.ID,
			Published:    v.CVE.Published.Time,
			LastModified: v.CVE.LastModified.Time,
			Severity:     severity,
			CVSS:         score,
			Payload:      raw,
		}
		rows = append(rows, row)
		ids = append(ids, v.CVE.ID)
	}
	slices.SortFunc(rows, func(a, b Row) int {
		return a.LastModified.Compare(b.LastModified)
	})

	scores, lookupErr := c.cfg.EPSS.LookupBatch(ctx, ids)
	for _, row := range rows {
		if s, ok := scores[row.CveID]; ok {
			row.EPSSScore = &s.Score
			row.EPSSPercentile = &s.Percentile
		}
		c.scores.Lock()
		stored, before, err := c.cfg.Repo.Upsert(ctx, row)
		c.scores.Unlock()
		if err != nil {
			return emitted, lookupErr, err
		}
		if isNews(stored, before) {
			c.emit(stored)
			emitted++
		}
	}
	return emitted, lookupErr, nil
}

func isNews(stored Row, before *Rating) bool {
	if before == nil {
		return time.Since(stored.Published) < recentAge
	}
	return stored.CVSS != before.CVSS ||
		(isLikelyExploited(stored.EPSSPercentile) &&
			!isLikelyExploited(before.EPSSPercentile))
}

func isLikelyExploited(percentile *float64) bool {
	return percentile != nil && *percentile >= AlertPercentile
}

func (c *Collector) keepScoresFresh(ctx context.Context) {
	for {
		wait := c.cfg.EPSSInterval
		err := c.refreshScores(ctx)
		if err != nil {
			err = fmt.Errorf("epss refresh: %w", err)
			wait = c.cfg.Interval
		}
		c.refreshErr.Store(&err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (c *Collector) refreshScores(ctx context.Context) error {
	ids, err := c.cfg.Repo.PublishedSince(ctx, time.Now().Add(-recentAge))
	if err != nil {
		return err
	}
	scores, err := c.cfg.EPSS.LookupBatch(ctx, ids)
	if err != nil {
		return err
	}
	c.scores.Lock()
	risen, err := c.cfg.Repo.UpdateEPSS(ctx, scores, AlertPercentile)
	c.scores.Unlock()
	if err != nil {
		return err
	}
	for _, row := range risen {
		c.emit(row)
	}
	return nil
}

func (c *Collector) emit(row Row) {
	body, _ := json.Marshal(row)
	c.cfg.Emitter.Emit(events.Event{
		Topic:     events.TopicCVENew,
		Timestamp: time.Now().UTC(),
		Source:    Name,
		Payload:   json.RawMessage(body),
	})
}
