/*
©AngelaMos | 2026
readloop_test.go

Tests for the loop that reads the frames of a connection

deliveredKinds sends frames through a real WebSocket and lists the kinds that
reach the handler.

Tests:
  The handler gets every frame, in the order in which they were sent
  A gap in the sequence numbers does not end the loop
  A snapshot in the middle of a connection reaches the handler as well

Connects to:
  readloop.go - the code under test
  client_test.go - has the server and reads testdata
  collector_test.go - has tickerFrame()
*/

package coinbase_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/coinbase"
)

func deliveredKinds(t *testing.T, frames ...[]byte) []coinbase.FrameType {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := coinbase.NewWSDialer(coinbase.DialerConfig{
		URL: newFakeServer(t, frames...).URL(),
	}).Dial(ctx)
	require.NoError(t, err)
	defer conn.Close()

	enough := errors.New("every frame was delivered")
	kinds := []coinbase.FrameType{}
	require.ErrorIs(t, coinbase.ReadLoop(ctx, conn, coinbase.NewSequencer(),
		func(_ context.Context, f coinbase.Frame) error {
			kinds = append(kinds, f.Kind)
			if len(kinds) == len(frames) {
				return enough
			}
			return nil
		}), enough)
	return kinds
}

func TestReadLoop_DeliversTickerFrames(t *testing.T) {
	require.Equal(t, []coinbase.FrameType{
		coinbase.FrameTypeSubscriptions,
		coinbase.FrameTypeTicker,
		coinbase.FrameTypeTicker,
	}, deliveredKinds(t,
		loadFixture(t, "subscriptions.json"),
		tickerFrame(1000, "BTC-USD", "42000", time.Now()),
		tickerFrame(1001, "BTC-USD", "42001", time.Now()),
	))
}

func TestReadLoop_GapIsLoggedButLoopContinues(t *testing.T) {
	require.Equal(t, []coinbase.FrameType{
		coinbase.FrameTypeSubscriptions,
		coinbase.FrameTypeTicker,
		coinbase.FrameTypeTicker,
	}, deliveredKinds(t,
		loadFixture(t, "subscriptions.json"),
		tickerFrame(100, "BTC-USD", "42000", time.Now()),
		tickerFrame(250, "BTC-USD", "42001", time.Now()),
	))
}

func TestReadLoop_DeliversASnapshotInTheMiddle(t *testing.T) {
	require.Equal(t, []coinbase.FrameType{
		coinbase.FrameTypeTicker,
		coinbase.FrameTypeSnapshot,
		coinbase.FrameTypeTicker,
	}, deliveredKinds(t,
		tickerFrame(100, "BTC-USD", "42000", time.Now()),
		loadFixture(t, "snapshot.json"),
		tickerFrame(1, "BTC-USD", "42164", time.Now()),
	))
}
