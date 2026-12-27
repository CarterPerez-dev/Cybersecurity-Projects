// ©AngelaMos | 2026
// collector.go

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

	// The letters A to X grade the flux in this channel. NOAA lists a second
	// one, 0.05-0.4nm, which reads far lower.
	flareChannel = "0.1-0.8nm"

	xrayBaseB = 1e-7
	xrayBaseC = 1e-6
	xrayBaseM = 1e-5
	xrayBaseX = 1e-4

	// How old the newest reading of a working feed can be. NOAA dates a Kp
	// value by the start of its three hours, publishes it when they are over
	// and replaces it three hours later.
	maxReadingAge = 30 * time.Minute
	maxKpAge      = 7 * time.Hour
)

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

	// Kp stays due until there is a current value. The next poll would be hours
	// away, and until then the other feeds would hide the failure.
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

func (c *Collector) Name() string { return Name }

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
	// An event also takes the readings off the page that have become too old.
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

// buildPayload leaves out readings that are too old. The collector still holds
// the last one of a feed that has stopped, and the event has the current time.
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

// checkAge finds the feeds that have stopped. NOAA goes on serving the last file
// of each, with the status 200.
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
	if flux <= 0 {
		return ""
	}
	if flux >= xrayBaseX {
		return fmt.Sprintf("X%.1f", flux/xrayBaseX)
	}
	if flux >= xrayBaseM {
		return fmt.Sprintf("M%.1f", flux/xrayBaseM)
	}
	if flux >= xrayBaseC {
		return fmt.Sprintf("C%.1f", flux/xrayBaseC)
	}
	if flux >= xrayBaseB {
		return fmt.Sprintf("B%.1f", flux/xrayBaseB)
	}
	return ""
}
