/*
©AngelaMos | 2026
redis_test.go

Test that the event stream follows the configuration

Uses the Redis honeypot as the server, because it reports every command.
It does not know XADD, so PublishEvent returns an error that the test ignores.

Tests:
  XADD names the configured key and maximum length

Connects to:
  redis.go - the code under test
  server.go (redisd) - publishes the commands that it receives
  service.go (testkit) - runs that server
  pgx_test.go - has newEvent()
*/

package store

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/redisd"
	"github.com/CarterPerez-dev/hive/internal/testkit"
)

func TestStreamFollowsTheConfiguration(t *testing.T) {
	h := testkit.NewHarness(t)
	h.Config.Redis.Port = testkit.FreePort(t)
	addr := h.Run(t, redisd.New(
		h.Config, h.Events, h.Logger, h.Tracker, h.Limiter,
	), h.Config.Redis.Port)
	commands := h.Bus.Subscribe(100, config.TopicCommand)

	streamer, err := NewRedisStreamer(config.StreamConfig{
		URL:       "redis://" + addr,
		StreamKey: "sensors:eu",
		MaxLen:    7,
	})
	require.NoError(t, err)
	defer func() { _ = streamer.Close() }()
	_ = streamer.PublishEvent(t.Context(), newEvent("1", time.Now()))

	for {
		var received struct{ Command, Raw string }
		require.NoError(t, json.Unmarshal(
			testkit.Next(t, commands).ServiceData, &received,
		))
		if received.Command == "XADD" {
			assert.Contains(t, received.Raw, "xadd sensors:eu maxlen ~ 7 * ")
			return
		}
	}
}
