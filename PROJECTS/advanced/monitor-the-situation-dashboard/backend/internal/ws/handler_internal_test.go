/*
©AngelaMos | 2026
handler_internal_test.go

Test for the number of connections that the handler remembers per client

It is in the package ws itself, because it reads a field that is not exported.

Tests:
  A client is forgotten when its last connection is closed

Connects to:
  handler.go - the code under test
*/

package ws

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cdrws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"
)

func TestHandler_ForgetsAClientWithoutConnections(t *testing.T) {
	h := NewHandlerWithConfig(HandlerConfig{Hub: NewHub(HubConfig{})})
	srv := httptest.NewServer(h)
	defer srv.Close()
	clients := func() int {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.conns)
	}

	c, _, err := cdrws.Dial(
		t.Context(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	require.NoError(t, err)
	require.Equal(t, 1, clients())

	require.NoError(t, c.CloseNow())
	require.Eventually(t, func() bool { return clients() == 0 },
		5*time.Second, 5*time.Millisecond)
}
