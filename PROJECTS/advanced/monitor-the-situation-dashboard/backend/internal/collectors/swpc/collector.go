/*
©AngelaMos | 2026
collector.go

Collector for the space weather

Solar wind, magnetic field and X-rays are polled every minute, the Kp index
every three hours, or every minute as long as there is no current one. Every
poll sends one event with the last reading of each feed, also if some of them
have failed. NOAA keeps serving the last file of a feed that has stopped, so
readings that are too old make the poll fail and are left out of the event. The
class of the X-rays is cut off after the first decimal and not rounded, as NOAA
defines it: 4.19e-5 W/m2 is M4.1.

Key exports:
  Collector, NewCollector, CollectorConfig - Polls the four feeds
  Name - Name of the feed

Connects to:
  client.go - fetches the files
  entity.go (alerts) - has the default rule for a high Kp or an X-class flare
  main.go - creates and runs it
*/

package swpc

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"time"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name                = "swpc"
	defaultFastInterval = time.Minute
	defaultSlowInterval = 3 * time.Hour

	flareChannel = "0.1-0.8nm"
	fluxOfB1     = 1e-7
	float32Error = 1e-7

	maxReadingAge = 30 * time.Minute
	maxKpAge      = 7 * time.Hour
)

var flareClasses = []struct {
	letter  string
	timesB1 int
}{
	{"X", 1000}, {"M", 100}, {"C", 10}, {"B", 1},
}

type Fetcher interface {
	FetchPlasma(ctx context.Context) ([]PlasmaTick, error)
	FetchMag(ctx context.Context) ([]MagTick, error)
	FetchKp(ctx context.Context) ([]KpTick, error)
	FetchXray(ctx context.Context) ([]XrayTick, error)
}

type Emitter interface {
	Emit(ev events.Event)
}

type StateRecorder interface {
	RecordSuccess(ctx context.Context, name string, eventCount int64)
	RecordError(ctx context.Context, name, errMsg string)
}

type CollectorConfig struct {
	FastInterval time.Duration
	SlowInterval time.Duration
	Fetcher      Fetcher
	Emitter      Emitter
	State        StateRecorder
	Logger       *slog.Logger
}

type Collector struct {
	cfg    CollectorConfig
	logger *slog.Logger

	latestKp     *KpTick
	latestPlasma *PlasmaTick
	latestMag    *MagTick
	latestXray   *XrayTick

	isKpDue bool
}

func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.FastInterval <= 0 {
		cfg.FastInterval = defaultFastInterval
	}
	if cfg.SlowInterval <= 0 {
		cfg.SlowInterval = defaultSlowInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Collector{cfg: cfg, logger: cfg.Logger, isKpDue: true}
}

func (c *Collector) Run(ctx context.Context) error {
	fast := time.NewTicker(c.cfg.FastInterval)
	defer fast.Stop()
	slow := time.NewTicker(c.cfg.SlowInterval)
	defer slow.Stop()

	c.tick(ctx)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-fast.C:
			c.tick(ctx)
		case <-slow.C:
			c.isKpDue = true
		}
	}
}

type feed struct {
	name string
	poll func(context.Context) error
}

func (c *Collector) tick(ctx context.Context) {
	feeds := []feed{
		{"plasma", c.pollPlasma},
		{"mag", c.pollMag},
		{"xray", c.pollXray},
	}
	if c.isKpDue {
		feeds = append(feeds, feed{"kp", c.pollKp})
	}
	hasFailed := false
	for _, f := range feeds {
		if err := f.poll(ctx); err != nil {
			c.logger.Warn("swpc poll failed", "feed", f.name, "err", err)
			c.cfg.State.RecordError(ctx, Name, err.Error())
			hasFailed = true
		}
	}
	if c.latestKp != nil || c.latestPlasma != nil ||
		c.latestMag != nil || c.latestXray != nil {
		c.emitCombined()
	}
	if !hasFailed {
		c.cfg.State.RecordSuccess(ctx, Name, 1)
	}
}

func (c *Collector) emitCombined() {
	body, _ := json.Marshal(c.buildPayload())
	c.cfg.Emitter.Emit(events.Event{
		Topic:     events.TopicSpaceWeather,
		Timestamp: time.Now().UTC(),
		Source:    Name,
		Payload:   json.RawMessage(body),
	})
}

func (c *Collector) buildPayload() map[string]any {
	now := time.Now().UTC()
	oldest := now.Add(-maxReadingAge - c.cfg.FastInterval)
	oldestKp := now.Add(-maxKpAge - c.cfg.SlowInterval)
	out := map[string]any{"ts": now}
	if c.latestKp != nil && c.latestKp.TimeTag.After(oldestKp) {
		out["kp"] = c.latestKp.Kp
	}
	if c.latestPlasma != nil && c.latestPlasma.TimeTag.After(oldest) {
		if v, ok := parseSWPCFloat(c.latestPlasma.Speed); ok {
			out["speed_kms"] = v
		}
		if v, ok := parseSWPCFloat(c.latestPlasma.Density); ok {
			out["density"] = v
		}
	}
	if c.latestMag != nil && c.latestMag.TimeTag.After(oldest) {
		if v, ok := parseSWPCFloat(c.latestMag.BzGSM); ok {
			out["bz_gsm"] = v
		}
	}
	if c.latestXray != nil && c.latestXray.TimeTag.After(oldest) {
		out["xray_flux"] = c.latestXray.Flux
		if cls := classifyXray(c.latestXray.Flux); cls != "" {
			out["xray_class"] = cls
		}
	}
	return out
}

func (c *Collector) pollPlasma(ctx context.Context) error {
	rows, err := c.cfg.Fetcher.FetchPlasma(ctx)
	if err != nil {
		return err
	}
	latest, err := lastMatch(
		rows,
		func(r PlasmaTick) bool { return !r.TimeTag.IsZero() },
	)
	if err != nil {
		return err
	}
	c.latestPlasma = latest
	return checkAge(latest.TimeTag, maxReadingAge)
}

func (c *Collector) pollMag(ctx context.Context) error {
	rows, err := c.cfg.Fetcher.FetchMag(ctx)
	if err != nil {
		return err
	}
	latest, err := lastMatch(
		rows,
		func(r MagTick) bool { return !r.TimeTag.IsZero() },
	)
	if err != nil {
		return err
	}
	c.latestMag = latest
	return checkAge(latest.TimeTag, maxReadingAge)
}

func (c *Collector) pollKp(ctx context.Context) error {
	rows, err := c.cfg.Fetcher.FetchKp(ctx)
	if err != nil {
		return err
	}
	latest, err := lastMatch(
		rows,
		func(r KpTick) bool { return !r.TimeTag.IsZero() },
	)
	if err != nil {
		return err
	}
	c.latestKp = latest
	err = checkAge(latest.TimeTag, maxKpAge)
	c.isKpDue = err != nil
	return err
}

func (c *Collector) pollXray(ctx context.Context) error {
	rows, err := c.cfg.Fetcher.FetchXray(ctx)
	if err != nil {
		return err
	}
	latest, err := lastMatch(
		rows,
		func(r XrayTick) bool {
			return !r.TimeTag.IsZero() && r.Energy == flareChannel &&
				r.Flux > 0
		},
	)
	if err != nil {
		return err
	}
	c.latestXray = latest
	return checkAge(latest.TimeTag, maxReadingAge)
}

func lastMatch[T any](rows []T, ok func(T) bool) (*T, error) {
	for i := len(rows) - 1; i >= 0; i-- {
		if ok(rows[i]) {
			r := rows[i]
			return &r, nil
		}
	}
	return nil, fmt.Errorf("swpc: no reading in %d rows", len(rows))
}

func checkAge(newest time.Time, maxAge time.Duration) error {
	if time.Since(newest) > maxAge {
		return fmt.Errorf("swpc: no reading since %s",
			newest.Format(time.RFC3339))
	}
	return nil
}

func parseSWPCFloat(s string) (float64, bool) {
	if s == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) {
		return 0, false
	}
	return f, true
}

func classifyXray(flux float64) string {
	tenthsOfB1 := int(flux * (1 + float32Error) / fluxOfB1 * 10)
	for _, class := range flareClasses {
		if tenths := tenthsOfB1 / class.timesB1; tenths >= 10 {
			return fmt.Sprintf("%s%d.%d", class.letter, tenths/10, tenths%10)
		}
	}
	return ""
}
