/*
©AngelaMos | 2026
websocket_test.go

Tests for who may open the live feed, and for how it is left

openFeed writes the upgrade request by hand, because each test needs a Host
and an Origin of its own.

Tests:
  Pages from the same address or a configured origin connect, others do not
  A dashboard that hangs up is no longer subscribed to the feed

Connects to:
  websocket.go - the code under test
  router.go - New() builds the server
  bus.go - SubscriberCount() shows who is still connected
*/

package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/mitre"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/internal/testkit"
)

func openFeed(
	t *testing.T, host, origin string, origins ...string,
) (status int, conn io.Closer, feed *event.Bus) {
	t.Helper()

	cfg := config.Default()
	cfg.API.CORSOrigins = origins
	logger := zerolog.Nop()
	feed = event.NewBus()
	server := httptest.NewServer(New(
		nil, feed, mitre.NewIndex(),
		session.NewTracker(), cfg, &logger,
	).router)
	t.Cleanup(server.Close)
	t.Cleanup(feed.Shutdown)

	req, err := http.NewRequestWithContext(
		t.Context(), http.MethodGet, server.URL+"/ws/events", nil,
	)
	require.NoError(t, err)
	req.Host = host
	for name, value := range map[string]string{
		"Origin":                origin,
		"Connection":            "Upgrade",
		"Upgrade":               "websocket",
		"Sec-WebSocket-Version": "13",
		"Sec-WebSocket-Key":     "dGhlIHNhbXBsZSBub25jZQ==",
	} {
		req.Header.Set(name, value)
	}

	resp, err := http.DefaultTransport.RoundTrip(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp.StatusCode, resp.Body, feed
}

func TestLiveFeedChecksWhereTheBrowserComesFrom(t *testing.T) {
	const (
		accepted = http.StatusSwitchingProtocols
		refused  = http.StatusForbidden

		local = "http://localhost:7119"
	)
	tests := []struct {
		name    string
		allowed string
		host    string
		origin  string
		status  int
	}{
		{"same address", "", "localhost:7119", local, accepted},
		{"configured", local, "localhost", local, accepted},
		{
			"configured with HTTPS", "https://hive.example",
			"backend:8000", "https://hive.example", accepted,
		},
		{"any", "*", "localhost", "http://a.example", accepted},
		{"foreign", local, "localhost:7119", "http://a.example", refused},
		{"other port", local, "localhost", "http://localhost:9", refused},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, _, _ := openFeed(
				t, tt.host, tt.origin, "http://b.example", tt.allowed,
			)
			assert.Equal(t, tt.status, status)
		})
	}
}

func TestClosedDashboardLeavesTheFeed(t *testing.T) {
	_, conn, feed := openFeed(t, "localhost", "http://localhost")
	subscribers := func(want int) func() bool {
		return func() bool { return feed.SubscriberCount() == want }
	}
	require.Eventually(t, subscribers(1), testkit.Timeout, testkit.Tick)

	require.NoError(t, conn.Close())
	assert.Eventually(t, subscribers(0), testkit.Timeout, testkit.Tick,
		"nobody listens, but the feed keeps the connection",
	)
}
