/*
©AngelaMos | 2026
connection.go

Records the requests that net/http answers without calling a handler

The library rejects a broken request on its own, such as one with a JNDI
lookup in the Host header or a TLS handshake on the plain port. Every
connection therefore keeps the first bytes of a request until capture
claims it. Bytes that nobody has claimed when the connection closes
belong to a request that no handler has seen.

The library also answers it, in words that give away a Go server. Only
that answer can be written to an unclaimed connection, so Apache's error
page is sent instead.

Two things are out of reach. A broken request that arrives in the same
packet as a valid one is answered but not recorded, and the first byte
of a later request is missing if it arrives before the server is done
with the one before.
*/

package httpd

import (
	"context"
	"net"
	"net/http"
	"sync"
)

const maxRawCapture = 2 * 1024

type connectionKey struct{}

type connection struct {
	*net.TCPConn
	refusal  func() []byte
	rejected func(raw []byte)

	mu      sync.Mutex
	claimed bool
	raw     []byte
}

func (c *connection) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)

	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.claimed {
		room := maxRawCapture - len(c.raw)
		c.raw = append(c.raw, p[:min(n, room)]...)
	}
	return n, err
}

func (c *connection) Write(p []byte) (int, error) {
	c.mu.Lock()
	claimed := c.claimed
	c.mu.Unlock()

	if claimed {
		return c.TCPConn.Write(p)
	}
	_, err := c.TCPConn.Write(c.refusal())
	return len(p), err
}

func (c *connection) Close() error {
	err := c.TCPConn.Close()

	c.mu.Lock()
	raw := c.raw
	c.raw = nil
	c.mu.Unlock()
	if len(raw) > 0 {
		c.rejected(raw)
	}
	return err
}

func (c *connection) setClaimed(claimed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.claimed, c.raw = claimed, nil
}

func claim(r *http.Request) {
	if c, ok := r.Context().Value(connectionKey{}).(*connection); ok {
		c.setClaimed(true)
	}
}

func withConnection(
	ctx context.Context, conn net.Conn,
) context.Context {
	return context.WithValue(ctx, connectionKey{}, conn)
}

type connectionListener struct {
	*net.TCPListener
	wrap func(conn *net.TCPConn) *connection
}

func (l *connectionListener) Accept() (net.Conn, error) {
	conn, err := l.AcceptTCP()
	if err != nil {
		return nil, err
	}
	return l.wrap(conn), nil
}

func (s *HTTPService) followConnection(
	conn net.Conn, state http.ConnState,
) {
	switch state {
	case http.StateNew:
		s.open.Add(1)
	case http.StateIdle:
		if c, ok := conn.(*connection); ok {
			c.setClaimed(false)
		}
	case http.StateClosed:
		s.open.Done()
	default:
	}
}
