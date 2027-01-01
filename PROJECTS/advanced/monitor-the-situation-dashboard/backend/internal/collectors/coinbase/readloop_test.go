/*
©AngelaMos | 2026
readloop_test.go

Tests for the loop that reads the frames of a connection

readFrames sends frames through a real WebSocket. It returns the kinds that
reach the handler, and what the loop has logged.

Tests:
  The handler gets every frame, in the order in which they were sent
  The frames of all channels are counted together, so none of them is a gap
  A number that is left out is logged as a gap and does not end the loop

Connects to:
  readloop.go, sequencer.go - the code under test
  client_test.go - has the server and reads testdata
*/

package coinbase_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/coinbase"
)

var sequenceNumber = regexp.MustCompile(`"sequence_num": \d+`)

func numbered(t *testing.T, seq int, name string) []byte {
	t.Helper()
	frame := loadFixture(t, name)
	require.Regexp(t, sequenceNumber, string(frame))
	return sequenceNumber.ReplaceAll(
		frame, fmt.Appendf(nil, `"sequence_num": %d`, seq))
}

func readFrames(
	t *testing.T,
	frames ...[]byte,
) (kinds []coinbase.FrameType, logged string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := coinbase.NewWSDialer(coinbase.DialerConfig{
		URL: newFakeServer(t, frames...).URL(),
	}).Dial(ctx)
	require.NoError(t, err)
	defer conn.Close()

	enough := errors.New("every frame was delivered")
	var written bytes.Buffer
	require.ErrorIs(t, coinbase.ReadLoop(ctx, conn,
		slog.New(slog.NewTextHandler(&written, nil)),
		func(_ context.Context, f coinbase.Frame) error {
			kinds = append(kinds, f.Kind)
			if len(kinds) == len(frames) {
				return enough
			}
			return nil
		}), enough)
	return kinds, written.String()
}

func TestReadLoop_CountsTheFramesOfAllChannelsTogether(t *testing.T) {
	kinds, logged := readFrames(t,
		numbered(t, 0, "snapshot.json"),
		numbered(t, 1, "subscriptions.json"),
		numbered(t, 2, "ticker.json"),
		numbered(t, 3, "heartbeats.json"),
		numbered(t, 4, "snapshot.json"),
		numbered(t, 5, "ticker.json"),
	)
	require.Equal(t, []coinbase.FrameType{
		coinbase.FrameTypeSnapshot,
		coinbase.FrameTypeSubscriptions,
		coinbase.FrameTypeTicker,
		coinbase.FrameTypeHeartbeats,
		coinbase.FrameTypeSnapshot,
		coinbase.FrameTypeTicker,
	}, kinds)
	require.Empty(t, logged)
}

func TestReadLoop_LogsAGapAndGoesOn(t *testing.T) {
	for _, afterTheGap := range []string{
		"ticker.json", "heartbeats.json", "subscriptions.json", "snapshot.json",
	} {
		kinds, logged := readFrames(t,
			numbered(t, 100, "ticker.json"),
			numbered(t, 250, afterTheGap),
			numbered(t, 251, "ticker.json"),
		)
		require.Len(t, kinds, 3)
		require.Equal(t, 1, strings.Count(logged, "coinbase seq gap"), logged)
		require.Contains(t, logged, "seq=250")
	}
}
