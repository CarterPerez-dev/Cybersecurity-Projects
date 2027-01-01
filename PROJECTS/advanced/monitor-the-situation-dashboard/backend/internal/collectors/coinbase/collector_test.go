/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the messages of Coinbase to events and bars

A local server sends the messages, and again from the first one to every new
connection, unless a test gives it several sessions. The bars are kept in
memory, so the tests need no database.

Tests:
  Every price goes out, and each minute is stored as one bar
  The bar of a minute goes on after a lost connection
  The open bars are stored when the collector stops
  A bar that cannot be stored is a failure but holds up no price
  The failure lasts until there is a bar of the same symbol, not of another
  The change over an hour needs almost an hour of prices, or the stored bars of
    the same symbol, and ignores what is older, also after a break
  Of many prices in a row, four a second of each symbol go out, and two a minute
    are reported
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
	err        error
	refused    map[string]time.Time
	unreadable string

	mu      sync.Mutex
	minutes []coinbase.MinuteBar
}

func (r *fakeRepo) UpsertMinute(
	ctx context.Context,
	b coinbase.MinuteBar,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := errors.Join(r.err, ctx.Err()); err != nil {
		return err
	}
	if b.Minute.Equal(r.refused[b.Symbol]) {
		return errors.New("bar of " + b.Symbol + " refused")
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
	if symbol == r.unreadable {
		return nil, errors.New("bars of " + symbol + " unreadable")
	}
	bars := []coinbase.MinuteBar{}
	for _, bar := range r.minutes {
		if bar.Symbol == symbol && !bar.Minute.Before(since) {
			bars = append(bars, bar)
		}
	}
	return bars, nil
}

func (r *fakeRepo) Bars(symbol string, start time.Time) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	bars := []string{}
	for _, b := range r.minutes {
		if b.Symbol == symbol {
			bars = append(bars, fmt.Sprintf("%s: %s %s %s %s",
				b.Minute.Sub(start), b.Open, b.High, b.Low, b.Close))
		}
	}
	return bars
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
		require.Equal(t, coinbase.Name, ev.Source)
		require.False(t, ev.Timestamp.IsZero())
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var sent struct {
			price
			TS     time.Time `json:"ts"`
			Volume string    `json:"volume_24h"`
		}
		require.NoError(t, json.Unmarshal(raw, &sent))
		require.True(t, ev.Timestamp.Equal(sent.TS))
		require.Equal(t, "1", sent.Volume)
		prices = append(prices, sent.price)
	}
	return prices
}

type fakeState struct {
	mu        sync.Mutex
	successes int
	events    int64
	failures  int
	outcomes  []string
}

const worked = "worked"

func (s *fakeState) RecordSuccess(_ context.Context, _ string, n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
	s.events += n
	s.outcomes = append(s.outcomes, worked)
}

func (s *fakeState) RecordError(_ context.Context, _, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures++
	s.outcomes = append(s.outcomes, msg)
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
	return receiveFrom(t, newFakeServer(t, served...), repo, len(frames))
}

func receiveFrom(
	t *testing.T,
	server *fakeServer,
	repo coinbase.Repository,
	prices int,
) ([]price, *fakeState) {
	t.Helper()
	emt, st := &fakeEmitter{}, &fakeState{}
	c := coinbase.NewCollector(coinbase.CollectorConfig{
		URL:           server.URL(),
		Repo:          repo,
		Emitter:       emt,
		State:         st,
		StateInterval: time.Nanosecond,
		Throttle:      time.Nanosecond,
		Reconnect: coinbase.ReconnectConfig{
			InitialInterval: time.Millisecond,
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- c.Run(ctx) }()
	require.Eventually(t,
		func() bool { return len(emt.Prices(t)) >= prices },
		10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
	return emt.Prices(t)[:prices], st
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
	require.Equal(t, []string{
		"0s: 42000 42002 42000 42002",
		"1m0s: 42003 42005 42003 42005",
	}, repo.Bars("BTC-USD", start))

	withoutDatabase, st := receive(t,
		&fakeRepo{err: errors.New("database is down")}, frames...)
	require.Equal(t, prices, withoutDatabase)
	require.Positive(t, st.failures)
}

func TestCollector_ABarOutlivesTheConnection(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Minute)
	bitcoin := func(seq int64, price string, after time.Duration) []byte {
		return tickerFrame(seq, "BTC-USD", price, start.Add(after))
	}
	repo := &fakeRepo{}
	_, st := receiveFrom(t, newServerWithSessions(t,
		[][]byte{
			bitcoin(0, "100", time.Second), bitcoin(1, "90", 2*time.Second),
		},
		[][]byte{
			bitcoin(0, "120", 40*time.Second), bitcoin(1, "130", time.Minute),
		},
		[][]byte{bitcoin(0, "125", 3*time.Minute)},
	), repo, 5)

	require.Zero(t, st.failures)
	require.Equal(t, []string{
		"0s: 100 120 90 120", "1m0s: 130 130 130 130", "3m0s: 125 125 125 125",
	}, repo.Bars("BTC-USD", start))
}

func TestCollector_FailsUntilThereIsANewBarOfTheSameSymbol(t *testing.T) {
	const refused = "bar of BTC-USD refused"
	start := time.Now().UTC().Truncate(time.Minute)
	frames := [][]byte{}
	for minute := range 3 {
		for _, symbol := range []string{"BTC-USD", "ETH-USD"} {
			frames = append(frames, tickerFrame(int64(len(frames)), symbol,
				"100", start.Add(time.Duration(minute)*time.Minute)))
		}
	}
	repo := &fakeRepo{refused: map[string]time.Time{"BTC-USD": start}}
	_, st := receive(t, repo, frames...)
	require.Equal(t,
		[]string{worked, worked, refused, refused, worked, worked},
		st.outcomes)
	require.Len(t, repo.Bars("ETH-USD", start), 3)
}

func TestCollector_ReportsTheChangeOverAnHour(t *testing.T) {
	now := time.Now().UTC()
	after := func(wait time.Duration, price string) []byte {
		return tickerFrame(1, "BTC-USD", price, now.Add(wait))
	}
	stored := func(symbol string, age time.Duration) []coinbase.MinuteBar {
		bars := []coinbase.MinuteBar{}
		for minute := age; minute > 0; minute -= time.Minute {
			bars = append(bars, minuteBar(symbol,
				now.Truncate(time.Minute).Add(-minute), 60000))
		}
		return bars
	}
	fivePercent := 5.0
	for name, tc := range map[string]struct {
		stored     []coinbase.MinuteBar
		unreadable string
		frames     [][]byte
		change     *float64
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
		"two hours of prices": {
			frames: [][]byte{
				after(0, "1"), after(61*time.Minute, "60000"),
				after(119*time.Minute, "63000"),
			},
			change: &fivePercent,
		},
		"an hour of prices after a break of hours": {
			frames: [][]byte{
				after(0, "1"), after(time.Second, "1"),
				after(2*time.Second, "1"), after(3*time.Hour, "60000"),
				after(3*time.Hour+58*time.Minute, "63000"),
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
			stored: stored("BTC-USD", 3*time.Hour),
			frames: [][]byte{after(0, "63000")},
			change: &fivePercent,
		},
		"prices from before a restart ten minutes ago": {
			stored: stored("BTC-USD", time.Hour),
			frames: [][]byte{
				after(0, "63000"), after(10*time.Minute, "63000"),
			},
			change: &fivePercent,
		},
		"prices of only the second symbol from before a restart": {
			stored:     stored("ETH-USD", time.Hour),
			unreadable: "BTC-USD",
			frames:     [][]byte{tickerFrame(1, "ETH-USD", "63000", now)},
			change:     &fivePercent,
		},
		"less than an hour from before a restart": {
			stored: stored("BTC-USD", 40*time.Minute),
			frames: [][]byte{after(0, "63000")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			prices, _ := receive(t, &fakeRepo{
				minutes: tc.stored, unreadable: tc.unreadable,
			}, tc.frames...)
			require.Equal(t, tc.change, prices[len(prices)-1].ChangePct1h)
		})
	}
}

func TestCollector_PassesOnFourPricesASecondAndReportsTwiceAMinute(
	t *testing.T,
) {
	const burst, pause = 200, 250 * time.Millisecond
	symbols := []string{"BTC-USD", "ETH-USD"}
	start := time.Now().UTC().Truncate(time.Minute)
	frames := [][]byte{}
	for i := range burst {
		frames = append(frames,
			tickerFrame(int64(i), symbols[i%len(symbols)], "42000", start))
	}
	frames = append(frames,
		tickerFrame(burst, "BTC-USD", "42000", start.Add(time.Minute)))
	repo, emt, st := &fakeRepo{}, &fakeEmitter{}, &fakeState{}
	c := coinbase.NewCollector(coinbase.CollectorConfig{
		URL:     newFakeServer(t, frames...).URL(),
		Repo:    repo,
		Emitter: emt,
		State:   st,
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan error, 1)
	began := time.Now()
	go func() { stopped <- c.Run(ctx) }()
	require.Eventually(t,
		func() bool { return len(repo.Bars("BTC-USD", start)) > 0 },
		10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)

	sent, atMost := map[string]int{}, 1+int(time.Since(began)/pause)
	for _, p := range emt.Prices(t) {
		sent[p.Symbol]++
	}
	for _, symbol := range symbols {
		require.NotZero(t, sent[symbol], symbol)
		require.LessOrEqual(t, sent[symbol], atMost, symbol)
	}
	require.Equal(t, 1, st.successes)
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
