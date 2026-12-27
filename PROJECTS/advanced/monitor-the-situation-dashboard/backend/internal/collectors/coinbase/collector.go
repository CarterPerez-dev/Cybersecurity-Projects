// ©AngelaMos | 2026
// collector.go

package coinbase

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/shopspring/decimal"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	Name            = "coinbase"
	defaultURL      = "wss://advanced-trade-ws.coinbase.com"
	defaultThrottle = 250 * time.Millisecond
	StateInterval   = 30 * time.Second
)

type Repository interface {
	UpsertMinute(ctx context.Context, b MinuteBar) error
	MinutesSince(
		ctx context.Context,
		symbol string,
		since time.Time,
	) ([]MinuteBar, error)
}

type Emitter interface {
	Emit(ev events.Event)
}

type StateRecorder interface {
	RecordSuccess(ctx context.Context, name string, eventCount int64)
	RecordError(ctx context.Context, name, errMsg string)
}

type CollectorConfig struct {
	URL           string
	ProductIDs    []string
	Repo          Repository
	Emitter       Emitter
	State         StateRecorder
	StateInterval time.Duration
	Dialer        Dialer
	Throttle      time.Duration
	Reconnect     ReconnectConfig
	Logger        *slog.Logger
}

type priceObs struct {
	ts    time.Time
	price decimal.Decimal
}

const (
	priceHistoryWindow = time.Hour
	// change_pct_1h is left out until the prices go back almost an hour. The
	// panel labels it "1H" and the default alert rules call it a 1h drop.
	minHistoryAge = 55 * time.Minute
)

type Collector struct {
	cfg          CollectorConfig
	dialer       Dialer
	logger       *slog.Logger
	mu           sync.Mutex
	lastEmit     map[string]time.Time
	priceHistory map[string][]priceObs
}

func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.URL == "" {
		cfg.URL = defaultURL
	}
	if len(cfg.ProductIDs) == 0 {
		cfg.ProductIDs = []string{defaultProductBTC, defaultProductETH}
	}
	if cfg.Throttle <= 0 {
		cfg.Throttle = defaultThrottle
	}
	if cfg.StateInterval <= 0 {
		cfg.StateInterval = StateInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	d := cfg.Dialer
	if d == nil {
		d = NewWSDialer(DialerConfig{URL: cfg.URL, ProductIDs: cfg.ProductIDs})
	}

	return &Collector{
		cfg:          cfg,
		dialer:       d,
		logger:       cfg.Logger,
		lastEmit:     make(map[string]time.Time),
		priceHistory: make(map[string][]priceObs),
	}
}

func (c *Collector) Name() string { return Name }

func (c *Collector) Run(ctx context.Context) error {
	c.loadPriceHistory(ctx)
	err := Reconnect(ctx, c.dialer, c.cfg.Reconnect, c.handleConn)
	if err != nil && !errors.Is(err, context.Canceled) &&
		!errors.Is(err, context.DeadlineExceeded) {
		c.cfg.State.RecordError(ctx, Name, err.Error())
	}
	return err
}

// Without this, the dashboard and the alerts have no 1h change for the first
// hour after a restart.
func (c *Collector) loadPriceHistory(ctx context.Context) {
	since := time.Now().Add(-priceHistoryWindow)
	for _, symbol := range c.cfg.ProductIDs {
		bars, err := c.cfg.Repo.MinutesSince(ctx, symbol, since)
		if err != nil {
			c.logger.Warn("load price history", "symbol", symbol, "err", err)
			continue
		}
		for _, bar := range bars {
			c.recordPrice(symbol, bar.Minute, bar.Open)
		}
	}
}

func (c *Collector) handleConn(ctx context.Context, conn *Conn) error {
	seq := NewSequencer()
	agg := NewAggregator()
	count, reported := int64(0), int64(0)
	var reportedAt time.Time
	var failed error

	loopErr := ReadLoop(
		ctx,
		conn,
		seq,
		func(hctx context.Context, f Frame) error {
			switch f.Kind {
			case FrameTypeUnknown, FrameTypeSubscriptions, FrameTypeHeartbeats:
				return nil
			case FrameTypeTicker, FrameTypeSnapshot:
				for _, tk := range f.Tickers {
					tick := Tick{
						Symbol:    tk.ProductID,
						TS:        f.Timestamp.UTC(),
						Price:     tk.Price,
						Volume24h: tk.Volume24h.Decimal,
					}
					if closed, _ := agg.Push(tick); closed != nil {
						failed = c.cfg.Repo.UpsertMinute(hctx, *closed)
						if failed != nil {
							c.logger.Warn(
								"upsert minute",
								"symbol",
								closed.Symbol,
								"minute",
								closed.Minute,
								"err",
								failed,
							)
						}
					}
					if c.shouldEmit(tick.Symbol) {
						c.emitTick(tick)
						count++
					}
					if time.Since(reportedAt) < c.cfg.StateInterval {
						continue
					}
					reportedAt = time.Now()
					if failed != nil {
						c.cfg.State.RecordError(hctx, Name, failed.Error())
						continue
					}
					c.cfg.State.RecordSuccess(hctx, Name, count-reported)
					reported = count
				}
			}
			return nil
		},
	)

	c.logger.Info("coinbase loop exit",
		"err", loopErrString(loopErr),
		"emit_count", count,
		"agg_open", aggLen(agg),
	)
	if errors.Is(loopErr, ErrFrameUnusable) {
		c.cfg.State.RecordError(ctx, Name, loopErr.Error())
	}
	return loopErr
}

func loopErrString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func aggLen(a *Aggregator) int {
	if a == nil {
		return 0
	}
	return len(a.open)
}

func (c *Collector) shouldEmit(symbol string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	last, ok := c.lastEmit[symbol]
	now := time.Now()
	if !ok || now.Sub(last) >= c.cfg.Throttle {
		c.lastEmit[symbol] = now
		return true
	}
	return false
}

type tickPayload struct {
	Symbol      string          `json:"symbol"`
	TS          time.Time       `json:"ts"`
	Price       decimal.Decimal `json:"price"`
	Volume24h   decimal.Decimal `json:"volume_24h"`
	ChangePct1h *float64        `json:"change_pct_1h,omitempty"`
}

func (c *Collector) emitTick(t Tick) {
	c.recordPrice(t.Symbol, t.TS, t.Price)
	payload := tickPayload{
		Symbol:    t.Symbol,
		TS:        t.TS,
		Price:     t.Price,
		Volume24h: t.Volume24h,
	}
	if pct, ok := c.changePct1h(t.Symbol, t.TS, t.Price); ok {
		payload.ChangePct1h = &pct
	}
	body, _ := json.Marshal(payload)
	c.cfg.Emitter.Emit(events.Event{
		Topic:     events.TopicCoinbasePrice,
		Timestamp: t.TS,
		Source:    Name,
		Payload:   json.RawMessage(body),
	})
}

// recordPrice keeps a sliding 1-hour window of (timestamp, price)
// observations per symbol so we can compute trailing percentage change
// without hitting the database on every tick.
func (c *Collector) recordPrice(
	symbol string,
	ts time.Time,
	price decimal.Decimal,
) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := ts.Add(-priceHistoryWindow)
	hist := c.priceHistory[symbol]
	drop := 0
	for drop < len(hist) && hist[drop].ts.Before(cutoff) {
		drop++
	}
	hist = append(hist[drop:], priceObs{ts: ts, price: price})
	c.priceHistory[symbol] = hist
}

// changePct1h returns the percent change from the oldest observation in
// the sliding window to `current`. Returns false if we haven't yet seen
// minHistoryAge of data — predicates against early-life ticks would
// otherwise fire on noisy short windows. Used by the alerts engine via
// the emitted `change_pct_1h` field.
func (c *Collector) changePct1h(
	symbol string,
	currentTs time.Time,
	current decimal.Decimal,
) (float64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hist := c.priceHistory[symbol]
	if len(hist) == 0 {
		return 0, false
	}
	oldest := hist[0]
	if currentTs.Sub(oldest.ts) < minHistoryAge {
		return 0, false
	}
	if oldest.price.IsZero() {
		return 0, false
	}
	pct, _ := current.Sub(oldest.price).Div(oldest.price).Float64()
	return pct * 100, true
}
