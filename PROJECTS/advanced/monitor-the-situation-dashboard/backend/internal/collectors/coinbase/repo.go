/*
©AngelaMos | 2026
repo.go

SQL for the minute bars of the prices

UpsertMinute stores a bar, or replaces the one that is there for the same
minute. MinutesSince returns the bars of one symbol, the oldest first.

Key exports:
  Repo, NewRepo - Reads and writes btc_eth_minute
  MinuteBar - The prices of a minute, and the 24-hour volume at its end

Connects to:
  collector.go - stores the closed bars and loads the last hour at startup
  aggregator.go - builds the bars
  retention.go - deletes the bars after 90 days
*/

package coinbase

import (
	"context"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/shopspring/decimal"
)

type MinuteBar struct {
	Symbol           string          `db:"symbol"`
	Minute           time.Time       `db:"minute"`
	Open             decimal.Decimal `db:"open"`
	High             decimal.Decimal `db:"high"`
	Low              decimal.Decimal `db:"low"`
	Close            decimal.Decimal `db:"close"`
	Volume24hAtClose decimal.Decimal `db:"volume_24h_at_close"`
}

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

func (r *Repo) UpsertMinute(ctx context.Context, b MinuteBar) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO btc_eth_minute (symbol, minute, open, high, low, close, volume_24h_at_close)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (symbol, minute) DO UPDATE SET
			open                = EXCLUDED.open,
			high                = EXCLUDED.high,
			low                 = EXCLUDED.low,
			close               = EXCLUDED.close,
			volume_24h_at_close = EXCLUDED.volume_24h_at_close`,
		b.Symbol, b.Minute, b.Open, b.High, b.Low, b.Close, b.Volume24hAtClose,
	)
	if err != nil {
		return fmt.Errorf("upsert minute %s @ %s: %w", b.Symbol, b.Minute, err)
	}
	return nil
}

func (r *Repo) MinutesSince(
	ctx context.Context,
	symbol string,
	since time.Time,
) ([]MinuteBar, error) {
	var bars []MinuteBar
	err := r.db.SelectContext(ctx, &bars, `
		SELECT symbol, minute, open, high, low, close, volume_24h_at_close
		  FROM btc_eth_minute
		 WHERE symbol = $1 AND minute >= $2
		 ORDER BY minute`, symbol, since)
	if err != nil {
		return nil, fmt.Errorf("minutes of %s: %w", symbol, err)
	}
	return bars, nil
}
