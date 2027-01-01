/*
©AngelaMos | 2026
repo_test.go

Tests for the stored minute bars, with a Postgres in a container

Tests:
  A second bar for the same minute replaces the first one
  MinutesSince returns the minutes of one symbol, the oldest first

Connects to:
  repo.go - the code under test
  collector_test.go - uses minuteBar() as well
  testdb.go - starts Postgres
*/

package coinbase_test

import (
	"context"
	"testing"
	"time"

	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/coinbase"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func minuteBar(symbol string, minute time.Time, open int64) coinbase.MinuteBar {
	return coinbase.MinuteBar{
		Symbol: symbol,
		Minute: minute,
		Open:   decimal.NewFromInt(open),
		High:   decimal.NewFromInt(open + 50),
		Low:    decimal.NewFromInt(open - 50),
		Close:  decimal.NewFromInt(open + 10),
	}
}

func TestRepo_UpsertMinuteUpdatesOHLC(t *testing.T) {
	repo := coinbase.NewRepo(testdb.New(t))
	ctx := context.Background()

	minute := time.Now().UTC().Truncate(time.Minute)
	bar := coinbase.MinuteBar{
		Symbol:           "ETH-USD",
		Minute:           minute,
		Open:             decimal.RequireFromString("2310.00"),
		High:             decimal.RequireFromString("2315.50"),
		Low:              decimal.RequireFromString("2308.10"),
		Close:            decimal.RequireFromString("2312.75"),
		Volume24hAtClose: decimal.RequireFromString("88.12300000"),
	}
	require.NoError(t, repo.UpsertMinute(ctx, bar))

	bar.Close = decimal.RequireFromString("2316.00")
	bar.High = decimal.RequireFromString("2317.00")
	require.NoError(t, repo.UpsertMinute(ctx, bar))

	stored, err := repo.MinutesSince(ctx, "ETH-USD", minute)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	require.True(t, stored[0].Close.Equal(bar.Close))
	require.True(t, stored[0].High.Equal(bar.High))
	require.True(t, stored[0].Volume24hAtClose.Equal(bar.Volume24hAtClose))
}

func TestRepo_MinutesSinceListsTheMinutesOfOneSymbolInOrder(t *testing.T) {
	repo := coinbase.NewRepo(testdb.New(t))
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Minute)
	for i := range 75 {
		at := now.Add(-time.Duration(i) * time.Minute)
		require.NoError(t,
			repo.UpsertMinute(ctx, minuteBar("BTC-USD", at, int64(40000+i))))
		require.NoError(t,
			repo.UpsertMinute(ctx, minuteBar("ETH-USD", at, 2300)))
	}

	bars, err := repo.MinutesSince(ctx, "BTC-USD", now.Add(-time.Hour))
	require.NoError(t, err)
	require.Len(t, bars, 61)
	for i, bar := range bars {
		require.Equal(t, "BTC-USD", bar.Symbol)
		require.True(t,
			bar.Minute.Equal(now.Add(time.Duration(i-60)*time.Minute)))
	}
}
