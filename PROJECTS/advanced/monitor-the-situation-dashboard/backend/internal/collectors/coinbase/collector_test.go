/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the messages of Coinbase to events and bars

A local server sends the messages, and again from the first one to every new
connection. The bars are kept in memory, so the tests need no database.

Tests:
  Every price goes out, and each minute is stored as one bar
  A bar that cannot be stored is a failure but holds up no price
  The change over an hour needs almost an hour of prices, or the stored bars
  A gap in the sequence numbers does not end the connection
  A price that is missing or six minutes old is a failure and is not shown
  A clock that is four minutes fast does no harm

Connects to:
  collector.go - the code under test
  client_test.go - has the server and reads testdata
  repo_test.go - has minuteBar()
*/

package coinbase_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/coinbase"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type fakeRepo struct {
	err error

	mu      sync.Mutex
	minutes []coinbase.MinuteBar
}

func (r *fakeRepo) UpsertMinute(_ context.Context, b coinbase.MinuteBar) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.minutes = append(r.minutes, b)
	return nil
}

func (r *fakeRepo) MinutesSince(
	_ context.Context,
	symbol string,
	since time.Time,
) ([]coinbase.MinuteBar, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	bars := []coinbase.MinuteBar{}
	for _, bar := range r.minutes {
		if bar.Symbol == symbol && !bar.Minute.Before(since) {
			bars = append(bars, bar)
		}
	}
	return bars, nil
}

func (r *fakeRepo) Minutes() []coinbase.MinuteBar {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]coinbase.MinuteBar(nil), r.minutes...)
}

type price struct {
	Symbol      string   `json:"symbol"`
	Price       string   `json:"price"`
	ChangePct1h *float64 `json:"change_pct_1h"`
}

type fakeEmitter struct {
	mu     sync.Mutex
	events []events.Event
}

func (e *fakeEmitter) Emit(ev events.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *fakeEmitter) Prices(t *testing.T) []price {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	prices := make([]price, 0, len(e.events))
	for _, ev := range e.events {
		require.Equal(t, events.TopicCoinbasePrice, ev.Topic)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var p price
		require.NoError(t, json.Unmarshal(raw, &p))
		prices = append(prices, p)
	}
	return prices
}

type fakeState struct {
	mu        sync.Mutex
	successes int
	events    int64
	failures  int
}

func (s *fakeState) RecordSuccess(_ context.Context, _ string, n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
	s.events += n
}

func (s *fakeState) RecordError(_ context.Context, _, _ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures++
}

func (s *fakeState) HasFailed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures > 0
}

func tickerFrame(seq int64, productID, price string, ts time.Time) []byte {
	body, _ := json.Marshal(map[string]any{
		"channel":      "ticker",
		"sequence_num": seq,
		"timestamp":    ts.Format(time.RFC3339Nano),
		"events": []any{
			map[string]any{
				"type": "update",
				"tickers": []any{
					map[string]any{
						"type":        "ticker",
						"product_id":  productID,
						"price":       price,
						"volume_24_h": "1.0",
					},
				},
			},
		},
	})
	return body
}

func receive(
	t *testing.T,
	repo coinbase.Repository,
	frames ...[]byte,
) ([]price, *fakeState) {
	t.Helper()
	served := append([][]byte{loadFixture(t, "subscriptions.json")}, frames...)
	emt, st := &fakeEmitter{}, &fakeState{}
	c := coinbase.NewCollector(coinbase.CollectorConfig{
		URL:           newFakeServer(t, served...).URL(),
		ProductIDs:    []string{"BTC-USD"},
		Repo:          repo,
		Emitter:       emt,
		State:         st,
		StateInterval: time.Nanosecond,
		Throttle:      time.Nanosecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- c.Run(ctx) }()
	require.Eventually(t,
		func() bool { return len(emt.Prices(t)) >= len(frames) },
		10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
	return emt.Prices(t)[:len(frames)], st
}

func TestCollector_EmitsPricesAndStoresOneBarPerMinute(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Minute).Add(time.Minute)
	frames := [][]byte{}
	for i := range 6 {
		frames = append(frames, tickerFrame(
			int64(i+1), "BTC-USD", fmt.Sprintf("4200%d", i),
			start.Add(time.Duration(i)*20*time.Second)))
	}

	repo := &fakeRepo{}
	prices, st := receive(t, repo, frames...)
	for i, p := range prices {
		require.Equal(t, "BTC-USD", p.Symbol)
		require.Equal(t, fmt.Sprintf("4200%d", i), p.Price)
	}
	require.GreaterOrEqual(t, st.successes, len(frames))
	require.EqualValues(t, st.successes, st.events)
	require.Zero(t, st.failures)

	bars := repo.Minutes()
	require.NotEmpty(t, bars)
	require.Equal(t, start, bars[0].Minute)
	require.Equal(t, "42000", bars[0].Open.String())
	require.Equal(t, "42002", bars[0].Close.String())

	withoutDatabase, st := receive(t,
		&fakeRepo{err: errors.New("database is down")}, frames...)
	require.Equal(t, prices, withoutDatabase)
	require.Positive(t, st.failures)
}

func TestCollector_ReportsTheChangeOverAnHour(t *testing.T) {
	now := time.Now().UTC()
	after := func(wait time.Duration, price string) []byte {
		return tickerFrame(1, "BTC-USD", price, now.Add(wait))
	}
	stored := func(age time.Duration) []coinbase.MinuteBar {
		bars := []coinbase.MinuteBar{}
		for minute := age; minute > 0; minute -= time.Minute {
			bars = append(bars, minuteBar("BTC-USD",
				now.Truncate(time.Minute).Add(-minute), 60000))
		}
		return bars
	}
	fivePercent := 5.0
	for name, tc := range map[string]struct {
		stored []coinbase.MinuteBar
		frames [][]byte
		change *float64
	}{
		"two minutes of prices": {
			frames: [][]byte{after(0, "60000"), after(2*time.Minute, "63000")},
		},
		"most of an hour of prices": {
			frames: [][]byte{after(0, "60000"), after(45*time.Minute, "63000")},
		},
		"an hour of prices": {
			frames: [][]byte{
				after(0, "60000"), after(28*time.Minute, "1"),
				after(58*time.Minute, "63000"),
			},
			change: &fivePercent,
		},
		"an hour of prices of something else": {
			frames: [][]byte{
				tickerFrame(1, "ETH-USD", "3000", now),
				after(58*time.Minute, "63000"),
			},
		},
		"prices from before a restart": {
			stored: stored(3 * time.Hour),
			frames: [][]byte{after(0, "63000")},
			change: &fivePercent,
		},
		"less than an hour from before a restart": {
			stored: stored(40 * time.Minute),
			frames: [][]byte{after(0, "63000")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			prices, _ := receive(t,
				&fakeRepo{minutes: tc.stored}, tc.frames...)
			require.Equal(t, tc.change, prices[len(prices)-1].ChangePct1h)
		})
	}
}

func TestCollector_KeepsTheConnectionAfterASequenceGap(t *testing.T) {
	now := time.Now().UTC()
	prices, st := receive(t, &fakeRepo{},
		tickerFrame(100, "BTC-USD", "42000", now),
		tickerFrame(500, "BTC-USD", "42100", now),
		tickerFrame(501, "BTC-USD", "42200", now),
	)

	require.Equal(t, []price{
		{Symbol: "BTC-USD", Price: "42000"},
		{Symbol: "BTC-USD", Price: "42100"},
		{Symbol: "BTC-USD", Price: "42200"},
	}, prices)
	require.Zero(t, st.failures)
}

func TestCollector_WorksWithAClockThatIsFourMinutesFast(t *testing.T) {
	prices, st := receive(t, &fakeRepo{}, tickerFrame(
		1, "BTC-USD", "42000", time.Now().Add(-4*time.Minute)))
	require.Equal(t, []price{{Symbol: "BTC-USD", Price: "42000"}}, prices)
	require.Zero(t, st.failures)
}

func TestCollector_AMissingOrOldPriceIsAFailureAndNotShown(t *testing.T) {
	current := tickerFrame(1, "BTC-USD", "42000", time.Now())
	for name, frame := range map[string][]byte{
		"no price": bytes.ReplaceAll(
			current, []byte(`"price"`), []byte(`"last_price"`)),
		"no time": bytes.ReplaceAll(
			current, []byte(`"timestamp"`), []byte(`"sent_at"`)),
		"a price from six minutes ago": tickerFrame(
			1, "BTC-USD", "42000", time.Now().Add(-6*time.Minute)),
	} {
		t.Run(name, func(t *testing.T) {
			emt, st := &fakeEmitter{}, &fakeState{}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stopped := make(chan error, 1)
			go func() {
				stopped <- coinbase.NewCollector(coinbase.CollectorConfig{
					URL:     newFakeServer(t, frame).URL(),
					Repo:    &fakeRepo{},
					Emitter: emt,
					State:   st,
				}).Run(ctx)
			}()
			require.Eventually(t,
				func() bool { return st.HasFailed() || len(emt.Prices(t)) > 0 },
				10*time.Second, 5*time.Millisecond)
			cancel()
			require.ErrorIs(t, <-stopped, context.Canceled)
			require.Empty(t, emt.Prices(t))
			require.Zero(t, st.successes)
		})
	}
}
