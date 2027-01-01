/*
©AngelaMos | 2026
repo_test.go

Tests for the stored minute bars, with a Postgres in a container

Tests:
  A later bar for the same minute continues the first one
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

func TestRepo_ALaterBarOfTheSameMinuteContinuesTheFirst(t *testing.T) {
	repo := coinbase.NewRepo(testdb.New(t))
	minute := time.Now().UTC().Truncate(time.Minute)
	for _, step := range []struct{ bar, stored [5]string }{
		{
			bar:    [5]string{"2310.5", "2315.5", "2308.1", "2312.75", "88.123"},
			stored: [5]string{"2310.5", "2315.5", "2308.1", "2312.75", "88.123"},
		},
		{
			bar:    [5]string{"2313", "2314", "2301", "2311.2", "90"},
			stored: [5]string{"2310.5", "2315.5", "2301", "2311.2", "90"},
		},
		{
			bar:    [5]string{"2311", "2320", "2311", "2319", "91"},
			stored: [5]string{"2310.5", "2320", "2301", "2319", "91"},
		},
	} {
		values := [5]decimal.Decimal{}
		for i, value := range step.bar {
			values[i] = decimal.RequireFromString(value)
		}
		require.NoError(t, repo.UpsertMinute(t.Context(), coinbase.MinuteBar{
			Symbol: "ETH-USD", Minute: minute,
			Open: values[0], High: values[1], Low: values[2], Close: values[3],
			Volume24hAtClose: values[4],
		}))

		bars, err := repo.MinutesSince(t.Context(), "ETH-USD", minute)
		require.NoError(t, err)
		require.Len(t, bars, 1)
		stored := [5]string{
			bars[0].Open.String(), bars[0].High.String(), bars[0].Low.String(),
			bars[0].Close.String(), bars[0].Volume24hAtClose.String(),
		}
		require.Equal(t, step.stored, stored)
	}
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
