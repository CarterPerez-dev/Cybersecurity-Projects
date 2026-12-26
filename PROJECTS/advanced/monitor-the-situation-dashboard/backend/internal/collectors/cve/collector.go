// ©AngelaMos | 2026
// collector.go

package cve

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                = "cve"
	defaultCVEInterval  = 5 * time.Minute
	defaultEPSSInterval = 6 * time.Hour
	recentAge           = 30 * 24 * time.Hour

	firstWindow   = 24 * time.Hour
	windowOverlap = time.Minute
	// NVD answers for 120 days at most. A week also keeps the answer small.
	maxWindow = 7 * 24 * time.Hour

	// The default CVE alert rule waits for the same EPSS percentile.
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

	// The NVD poll and the score refresh both write scores, and both compare
	// them with the ones before. At the same time, both would announce a rise.
	scores sync.Mutex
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
	if err != nil {
		c.logger.Warn("nvd poll", "err", err)
		c.cfg.State.RecordError(ctx, Name, err.Error())
		return
	}
	c.cfg.State.RecordSuccess(ctx, Name, emitted)
}

// poll reads everything since the newest change in the database, so a poll
// that failed or a backend that was down leaves no gap.
func (c *Collector) poll(ctx context.Context) (int64, error) {
	now := time.Now().UTC()
	newest, err := c.cfg.Repo.NewestChange(ctx, now.Add(-firstWindow))
	if err != nil {
		return 0, err
	}
	emitted := int64(0)
	for start := newest.Add(-windowOverlap); start.Before(now); {
		end := start.Add(maxWindow)
		if end.After(now) {
			end = now
		}
		n, err := c.readWindow(ctx, start, end)
		emitted += n
		if err != nil {
			return emitted, err
		}
		start = end
	}
	return emitted, nil
}

// readWindow stores the oldest change first and stops at the first failure.
// Otherwise the newest stored change would hide the ones that are missing.
func (c *Collector) readWindow(
	ctx context.Context,
	start, end time.Time,
) (int64, error) {
	resp, err := c.cfg.NVD.Fetch(ctx, start, end)
	if err != nil {
		return 0, err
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

	scores, err := c.cfg.EPSS.LookupBatch(ctx, ids)
	if err != nil {
		c.logger.Warn("epss lookup", "err", err)
	}

	emitted := int64(0)
	for _, row := range rows {
		if s, ok := scores[row.CveID]; ok {
			row.EPSSScore = &s.Score
			row.EPSSPercentile = &s.Percentile
		}
		c.scores.Lock()
		stored, before, err := c.cfg.Repo.Upsert(ctx, row)
		c.scores.Unlock()
		if err != nil {
			return emitted, err
		}
		if isNews(stored, before) {
			c.emit(stored)
			emitted++
		}
	}
	return emitted, nil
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

// keepScoresFresh runs next to the NVD poll, not inside it: looking up a
// month of CVEs can take longer than the time between two polls.
func (c *Collector) keepScoresFresh(ctx context.Context) {
	for {
		wait := c.cfg.EPSSInterval
		if err := c.refreshScores(ctx); err != nil {
			c.logger.Warn("epss refresh", "err", err)
			wait = c.cfg.Interval
		}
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
