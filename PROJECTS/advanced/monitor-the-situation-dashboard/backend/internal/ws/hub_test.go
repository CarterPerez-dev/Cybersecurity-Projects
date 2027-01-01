/*
©AngelaMos | 2026
hub_test.go

Tests for the hub, with real connections to a local server

Tests:
  A connection that ends makes room for another one
  Every browser gets every event of its topics, whatever the others asked for
  A browser that does not read for a moment still gets 256 events in a row
  A connection stays if the browser answers the pings, and ends if it does not
  A connection gets the events of its topics and no others
  A message from the browser does not end the connection
  A connection with a full buffer is closed with StatusPolicyViolation

Connects to:
  hub.go - the code under test
  handler_test.go - uses connect() and next() as well
*/

package ws_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cdrws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ws"
)

const (
	patience = 5 * time.Second
	interval = 5 * time.Millisecond
)

func dial(
	t *testing.T,
	hub *ws.Hub,
	query string,
	onPing func(context.Context, []byte) (answer bool),
) *cdrws.Conn {
	t.Helper()
	srv := httptest.NewServer(
		ws.NewHandlerWithConfig(ws.HandlerConfig{Hub: hub}))
	t.Cleanup(srv.Close)
	c, _, err := cdrws.Dial(t.Context(),
		"ws"+strings.TrimPrefix(srv.URL, "http")+query,
		&cdrws.DialOptions{OnPingReceived: onPing})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

func connect(t *testing.T, hub *ws.Hub, query string) *cdrws.Conn {
	t.Helper()
	c := dial(t, hub, query, nil)
	requireConnections(t, hub, 1)
	return c
}

func requireConnections(t *testing.T, hub *ws.Hub, count int) {
	t.Helper()
	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == count
	}, patience, interval)
}

func next(t *testing.T, c *cdrws.Conn) (message string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), patience)
	defer cancel()
	_, raw, err := c.Read(ctx)
	require.NoError(t, err)
	return string(raw)
}

func TestHub_AConnectionThatEndsMakesRoomForAnother(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{MaxSubscribers: 1})
	for range 3 {
		c := connect(t, hub, "")
		hub.Broadcast(events.TopicHeartbeat, nil)
		require.Contains(t, next(t, c), `"ch":"heartbeat"`)
		require.NoError(t, c.CloseNow())
		requireConnections(t, hub, 0)
	}
}

func TestHub_EveryBrowserGetsEveryEventOfItsTopics(t *testing.T) {
	const beats = 10
	hub := ws.NewHub(ws.HubConfig{})
	forCVEs := dial(t, hub, "?topics=cve_new", nil)
	forBeats := []*cdrws.Conn{
		dial(t, hub, "?topics=heartbeat", nil), dial(t, hub, "", nil),
	}
	requireConnections(t, hub, 1+len(forBeats))
	for range beats {
		hub.Broadcast(events.TopicHeartbeat, nil)
		for _, browser := range forBeats {
			require.Contains(t, next(t, browser), `"ch":"heartbeat"`)
		}
	}
	hub.Broadcast(events.TopicCVENew, nil)
	require.Contains(t, next(t, forCVEs), `"ch":"cve_new"`)
}

func TestHub_KeepsABurstForABrowserThatIsBusy(t *testing.T) {
	const burst = 256
	hub := ws.NewHub(ws.HubConfig{})
	c := connect(t, hub, "")
	for i := range burst {
		hub.Broadcast(events.TopicHeartbeat, []byte(strconv.Itoa(i)))
	}
	for i := range burst {
		require.Contains(t, next(t, c), fmt.Sprintf(`"data":%d,`, i))
	}
}

func TestHub_KeepsAConnectionThatAnswersItsPings(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{PingInterval: interval})
	var pings atomic.Int32
	dial(t, hub, "", func(context.Context, []byte) bool {
		pings.Add(1)
		return true
	}).CloseRead(t.Context())
	require.Eventually(t, func() bool { return pings.Load() > 2 },
		patience, interval)
	require.Equal(t, 1, hub.SubscriberCount())
}

func TestHub_EndsAConnectionThatAnswersNoPing(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{
		PingInterval: interval, PingTimeout: interval,
	})
	c := dial(t, hub, "", func(context.Context, []byte) bool { return false })
	ctx, cancel := context.WithTimeout(t.Context(), patience)
	defer cancel()
	_, _, err := c.Read(ctx)
	require.Error(t, err)
	require.NoError(t, ctx.Err())
	requireConnections(t, hub, 0)
}

func TestHub_SubscribeAndReceive(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{})

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := cdrws.Accept(
				w,
				r,
				&cdrws.AcceptOptions{InsecureSkipVerify: true},
			)
			require.NoError(t, err)
			_ = hub.Serve(r.Context(), c, []events.Topic{events.TopicHeartbeat})
		}),
	)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := cdrws.Dial(ctx, wsURL, nil)
	require.NoError(t, err)
	defer func() { _ = conn.CloseNow() }()

	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == 1
	}, time.Second, 10*time.Millisecond)

	hub.Broadcast(events.TopicHeartbeat, []byte(`{"ts":"x"}`))

	_, msg, err := conn.Read(ctx)
	require.NoError(t, err)
	require.Contains(t, string(msg), `"ch":"heartbeat"`)
}

func TestHub_TopicFiltering(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{})

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := cdrws.Accept(
				w,
				r,
				&cdrws.AcceptOptions{InsecureSkipVerify: true},
			)
			require.NoError(t, err)
			_ = hub.Serve(r.Context(), c, []events.Topic{events.TopicHeartbeat})
		}),
	)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := cdrws.Dial(ctx, wsURL, nil)
	require.NoError(t, err)
	defer func() { _ = conn.CloseNow() }()

	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == 1
	}, time.Second, 10*time.Millisecond)

	hub.Broadcast(events.TopicCVENew, []byte(`{"id":"CVE-2026-0001"}`))
	hub.Broadcast(events.TopicHeartbeat, []byte(`{"ts":"y"}`))

	readCtx, readCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer readCancel()

	_, msg, err := conn.Read(readCtx)
	require.NoError(t, err)
	require.Contains(t, string(msg), `"ch":"heartbeat"`)
	require.NotContains(t, string(msg), "CVE-2026-0001")
}

func TestHub_ClientMessageDoesNotKillConnection(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{})

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := cdrws.Accept(
				w,
				r,
				&cdrws.AcceptOptions{InsecureSkipVerify: true},
			)
			require.NoError(t, err)
			_ = hub.Serve(r.Context(), c, []events.Topic{events.TopicHeartbeat})
		}),
	)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := cdrws.Dial(ctx, wsURL, nil)
	require.NoError(t, err)
	defer func() { _ = conn.CloseNow() }()

	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == 1
	}, time.Second, 10*time.Millisecond)

	require.NoError(
		t,
		conn.Write(ctx, cdrws.MessageText, []byte(`{"op":"init"}`)),
	)

	time.Sleep(100 * time.Millisecond)
	hub.Broadcast(events.TopicHeartbeat, []byte(`{"ts":"after-init"}`))

	readCtx, readCancel := context.WithTimeout(ctx, time.Second)
	defer readCancel()
	_, msg, err := conn.Read(readCtx)
	require.NoError(t, err, "connection must survive client init message")
	require.Contains(t, string(msg), "after-init")
	require.Equal(t, 1, hub.SubscriberCount())
}

func TestHub_SlowConsumerClosed(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{SubscriberBufferSize: 2})

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := cdrws.Accept(
				w,
				r,
				&cdrws.AcceptOptions{InsecureSkipVerify: true},
			)
			require.NoError(t, err)
			_ = hub.Serve(r.Context(), c, []events.Topic{events.TopicHeartbeat})
		}),
	)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := cdrws.Dial(ctx, wsURL, nil)
	require.NoError(t, err)
	defer func() { _ = conn.CloseNow() }()

	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == 1
	}, time.Second, 10*time.Millisecond)

	for i := 0; i < 200; i++ {
		hub.Broadcast(events.TopicHeartbeat, []byte(`{"i":1}`))
	}

	var ce cdrws.CloseError
	for {
		_, _, err = conn.Read(ctx)
		if err == nil {
			continue
		}
		if errors.As(err, &ce) {
			break
		}
		t.Fatalf("expected close error, got %v", err)
	}
	require.Equal(t, cdrws.StatusPolicyViolation, ce.Code)
}
