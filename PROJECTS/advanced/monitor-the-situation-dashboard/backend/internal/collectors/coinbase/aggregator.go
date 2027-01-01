/*
©AngelaMos | 2026
aggregator.go

Turns the prices of each symbol into one bar per minute

Push adds a price to the open bar of its symbol. The first price of a later
minute closes that bar, and Push returns it next to the new one. Flush returns
all bars that are still open. The volume is that of the last 24 hours, because a
ticker message does not say how much was traded since the one before.

Key exports:
  Aggregator, NewAggregator - Holds the open bar of each symbol
  Tick - A price with its symbol, its time and the 24-hour volume

Connects to:
  collector.go - pushes every price and stores the bars
  repo.go - MinuteBar is the type of a bar
*/

package coinbase

import (
	"time"

	"github.com/shopspring/decimal"
)

type Tick struct {
	Symbol    string
	TS        time.Time
	Price     decimal.Decimal
	Volume24h decimal.Decimal
}

type Aggregator struct {
	open map[string]MinuteBar
}

func NewAggregator() *Aggregator {
	return &Aggregator{open: make(map[string]MinuteBar)}
}

func (a *Aggregator) Push(t Tick) (*MinuteBar, MinuteBar) {
	minute := t.TS.UTC().Truncate(time.Minute)
	cur, exists := a.open[t.Symbol]

	if !exists {
		cur = MinuteBar{
			Symbol:           t.Symbol,
			Minute:           minute,
			Open:             t.Price,
			High:             t.Price,
			Low:              t.Price,
			Close:            t.Price,
			Volume24hAtClose: t.Volume24h,
		}
		a.open[t.Symbol] = cur
		return nil, cur
	}

	if minute.After(cur.Minute) {
		closed := cur
		cur = MinuteBar{
			Symbol:           t.Symbol,
			Minute:           minute,
			Open:             t.Price,
			High:             t.Price,
			Low:              t.Price,
			Close:            t.Price,
			Volume24hAtClose: t.Volume24h,
		}
		a.open[t.Symbol] = cur
		return &closed, cur
	}

	if t.Price.GreaterThan(cur.High) {
		cur.High = t.Price
	}
	if t.Price.LessThan(cur.Low) {
		cur.Low = t.Price
	}
	cur.Close = t.Price
	cur.Volume24hAtClose = t.Volume24h
	a.open[t.Symbol] = cur
	return nil, cur
}

func (a *Aggregator) Flush() []MinuteBar {
	out := make([]MinuteBar, 0, len(a.open))
	for _, bar := range a.open {
		out = append(out, bar)
	}
	a.open = make(map[string]MinuteBar)
	return out
}
