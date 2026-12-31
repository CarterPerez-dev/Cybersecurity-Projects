/*
©AngelaMos | 2026
server.go

TCP listener of the MySQL decoy

Listen and Serve are two steps, so that the backend can refuse to start when the
port is not to be had. Every connection gets a goroutine, 128 of them at most. A
further one is closed at once, because anybody can connect and the HTTP server
runs in the same process. A network has to hold fewer connections than there are
places left to get another one. So whoever takes all he can get leaves half of
the places to everybody else. When Accept fails, the loop waits 5 ms, then twice
as long each time, up to a second. Serve returns when the context has ended and
the open connections are done.

Key exports:
  Listen - Opens the port
  Serve - Accepts connections until the context ends
  ConnectionHandler - What is called for every connection

Connects to:
  main.go (canary) - calls both if MYSQL_FAKE_ENABLED is true
  handler.go - Handler is the ConnectionHandler
  clientip.go - Network() counts a whole IPv6 /64 as one visitor
*/

package mysql

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/clientip"
)

const (
	tcpNetwork     = "tcp"
	maxConnections = 128

	minAcceptDelay = 5 * time.Millisecond
	maxAcceptDelay = time.Second
)

type ConnectionHandler interface {
	HandleConnection(ctx context.Context, conn net.Conn)
}

func Listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, tcpNetwork, addr)
	if err != nil {
		return nil, fmt.Errorf("mysql: listen on %s: %w", addr, err)
	}
	slog.InfoContext(ctx, "mysql: listener started",
		"addr", listener.Addr().String())
	return listener, nil
}

func Serve(ctx context.Context, listener net.Listener, h ConnectionHandler) {
	context.AfterFunc(ctx, func() {
		if err := listener.Close(); err != nil {
			slog.WarnContext(ctx, "mysql: close listener", "error", err)
		}
	})
	acceptLogins(ctx, listener, h)
}

type places struct {
	mu     sync.Mutex
	taken  int
	heldBy map[string]int
}

func (p *places) take(network string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.heldBy[network] >= maxConnections-p.taken {
		return false
	}
	p.taken++
	p.heldBy[network]++
	return true
}

func (p *places) giveBack(network string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.taken--
	p.heldBy[network]--
	if p.heldBy[network] == 0 {
		delete(p.heldBy, network)
	}
}

func acceptLogins(
	ctx context.Context,
	listener net.Listener,
	h ConnectionHandler,
) {
	var connections sync.WaitGroup
	defer connections.Wait()

	open := places{heldBy: map[string]int{}}
	var delay time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			delay = min(max(2*delay, minAcceptDelay), maxAcceptDelay)
			slog.WarnContext(ctx, "mysql: accept",
				"error", err, "retry_in", delay)
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			continue
		}
		delay = 0

		sourceHost := remoteHost(conn)
		network := clientip.Network(sourceHost)
		if !open.take(network) {
			slog.WarnContext(ctx, "mysql: connection limit reached",
				"limit", maxConnections, "source_ip", sourceHost)
			if cErr := conn.Close(); cErr != nil {
				slog.WarnContext(ctx, "mysql: close connection", "error", cErr)
			}
			continue
		}
		connections.Go(func() {
			defer open.giveBack(network)
			h.HandleConnection(ctx, conn)
		})
	}
}
