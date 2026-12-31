/*
©AngelaMos | 2026
handler_test.go

Tests for the limits on WebSocket connections

Tests:
  A client is refused when it has as many connections as it may have
  All addresses of an IPv6 /64 network share one limit, others do not
  A connection that is closed makes room for the next one
  Reading from a connection for which the hub has no room ends in an error

Connects to:
  handler.go, hub.go - the code under test
*/

package ws_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	cdrws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ws"
)

func TestHandler_PerIPCap_RejectsBeyondLimit(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{})
	h := ws.NewHandlerWithConfig(ws.HandlerConfig{
		Hub:           hub,
		MaxConnsPerIP: 2,
	})
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = "203.0.113.7:1111"
			h.ServeHTTP(w, r)
		}),
	)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conns := make([]*cdrws.Conn, 0, 2)
	for i := 0; i < 2; i++ {
		c, _, err := cdrws.Dial(ctx, wsURL, nil)
		require.NoError(t, err)
		conns = append(conns, c)
	}
	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == 2
	}, time.Second, 10*time.Millisecond)

	_, resp, err := cdrws.Dial(ctx, wsURL, nil)
	require.Error(t, err, "third connection from same IP must be rejected")
	if resp != nil {
		require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	}

	for _, c := range conns {
		_ = c.CloseNow()
	}
}

func TestHandler_PerIPCap_CountsAnIPv6NetworkAsOneClient(t *testing.T) {
	const accepted, refused = http.StatusSwitchingProtocols,
		http.StatusTooManyRequests
	srv := httptest.NewServer(ws.NewHandlerWithConfig(ws.HandlerConfig{
		Hub:              ws.NewHub(ws.HubConfig{}),
		MaxConnsPerIP:    2,
		TrustedProxyHops: 1,
	}))
	defer srv.Close()
	connect := func(ip string) (*cdrws.Conn, int) {
		c, resp, err := cdrws.Dial(
			t.Context(),
			"ws"+strings.TrimPrefix(srv.URL, "http"),
			&cdrws.DialOptions{HTTPHeader: http.Header{
				"X-Forwarded-For": {ip},
			}},
		)
		if resp == nil {
			t.Error(err)
			return nil, 0
		}
		return c, resp.StatusCode
	}

	first, status := connect("2001:db8:1:2::1")
	require.Equal(t, accepted, status)
	for ip, want := range map[string]int{
		"2001:db8:1:2:ffff::1": accepted, "2001:db8:1:3::1": accepted,
	} {
		_, status = connect(ip)
		require.Equal(t, want, status, ip)
	}
	_, status = connect("2001:db8:1:2::3")
	require.Equal(t, refused, status)

	require.NoError(t, first.CloseNow())
	require.Eventually(t, func() bool {
		_, status := connect("2001:db8:1:2::3")
		return status == accepted
	}, 5*time.Second, 10*time.Millisecond)
}

func TestHandler_HubCapacity_RefusesNewConn(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{MaxSubscribers: 1})
	h := ws.NewHandlerWithConfig(ws.HandlerConfig{
		Hub:           hub,
		MaxConnsPerIP: 100,
	})
	var ipMu sync.Mutex
	ipCounter := 0
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ipMu.Lock()
			ipCounter++
			r.RemoteAddr = "10.0.0." + string(rune('0'+ipCounter)) + ":1111"
			ipMu.Unlock()
			h.ServeHTTP(w, r)
		}),
	)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	c1, _, err := cdrws.Dial(ctx, wsURL, nil)
	require.NoError(t, err)
	defer func() { _ = c1.CloseNow() }()

	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == 1
	}, time.Second, 10*time.Millisecond)

	c2, _, err := cdrws.Dial(ctx, wsURL, nil)
	if err == nil {
		_, _, readErr := c2.Read(ctx)
		require.Error(
			t,
			readErr,
			"second connection should be closed by hub at capacity",
		)
		_ = c2.CloseNow()
	}
}
