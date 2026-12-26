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
	return &Collector{cfg: cfg, logger: cfg.Logger}
}

func (c *Collector) Name() string { return Name }

func (c *Collector) Run(ctx context.Context) error {
	fast := time.NewTicker(c.cfg.FastInterval)
	defer fast.Stop()
	slow := time.NewTicker(c.cfg.SlowInterval)
	defer slow.Stop()

	c.tickFast(ctx)
	c.tickSlow(ctx)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-fast.C:
			c.tickFast(ctx)
		case <-slow.C:
			c.tickSlow(ctx)
		}
	}
}

func (c *Collector) tickFast(ctx context.Context) {
	feeds := []struct {
		name string
		poll func(context.Context) error
	}{
		{"plasma", c.pollPlasma},
		{"mag", c.pollMag},
		{"xray", c.pollXray},
	}
	answered := 0
	for _, feed := range feeds {
		if err := feed.poll(ctx); err != nil {
			c.recordFailure(ctx, feed.name, err)
			continue
		}
		answered++
	}
	if answered > 0 {
		c.emitCombined()
	}
	if answered == len(feeds) {
		c.cfg.State.RecordSuccess(ctx, Name, 1)
	}
}

func (c *Collector) tickSlow(ctx context.Context) {
	if err := c.pollKp(ctx); err != nil {
		c.recordFailure(ctx, "kp", err)
		return
	}
	c.emitCombined()
}

func (c *Collector) recordFailure(
	ctx context.Context,
	feed string,
	err error,
) {
	c.logger.Warn("swpc poll failed", "feed", feed, "err", err)
	c.cfg.State.RecordError(ctx, Name, err.Error())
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
	if c.latestXray != nil && c.latestXray.TimeTag.After(oldest) &&
		c.latestXray.Flux > 0 {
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
	if latest := lastMatch(
		rows,
		func(r PlasmaTick) bool { return !r.TimeTag.IsZero() },
	); latest != nil {
		c.latestPlasma = latest
	}
	return nil
}

func (c *Collector) pollMag(ctx context.Context) error {
	rows, err := c.cfg.Fetcher.FetchMag(ctx)
	if err != nil {
		return err
	}
	if latest := lastMatch(
		rows,
		func(r MagTick) bool { return !r.TimeTag.IsZero() },
	); latest != nil {
		c.latestMag = latest
	}
	return nil
}

func (c *Collector) pollKp(ctx context.Context) error {
	rows, err := c.cfg.Fetcher.FetchKp(ctx)
	if err != nil {
		return err
	}
	if latest := lastMatch(
		rows,
		func(r KpTick) bool { return !r.TimeTag.IsZero() },
	); latest != nil {
		c.latestKp = latest
	}
	return nil
}

func (c *Collector) pollXray(ctx context.Context) error {
	rows, err := c.cfg.Fetcher.FetchXray(ctx)
	if err != nil {
		return err
	}
	if latest := lastMatch(
		rows,
		func(r XrayTick) bool {
			return !r.TimeTag.IsZero() && r.Energy == flareChannel
		},
	); latest != nil {
		c.latestXray = latest
	}
	return nil
}

func lastMatch[T any](rows []T, ok func(T) bool) *T {
	for i := len(rows) - 1; i >= 0; i-- {
		if ok(rows[i]) {
			r := rows[i]
			return &r
		}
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
