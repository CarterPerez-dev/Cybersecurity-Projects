// ©AngelaMos | 2026
// server.go

package mysql

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"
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

func Run(
	ctx context.Context,
	addr string,
	h ConnectionHandler,
) error {
	if h == nil {
		return fmt.Errorf("mysql: nil connection handler")
	}
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, tcpNetwork, addr)
	if err != nil {
		return fmt.Errorf("mysql: listen %s: %w", addr, err)
	}
	defer func() {
		if cErr := listener.Close(); cErr != nil &&
			!errors.Is(cErr, net.ErrClosed) {
			slog.WarnContext(ctx, "mysql: close listener", "error", cErr)
		}
	}()

	slog.InfoContext(
		ctx,
		"mysql: listener started",
		"addr",
		listener.Addr().String(),
	)

	go func() {
		<-ctx.Done()
		if cErr := listener.Close(); cErr != nil &&
			!errors.Is(cErr, net.ErrClosed) {
			slog.WarnContext(
				ctx,
				"mysql: shutdown close listener",
				"error",
				cErr,
			)
		}
	}()

	serve(ctx, listener, h)
	return nil
}

func serve(
	ctx context.Context,
	listener net.Listener,
	h ConnectionHandler,
) {
	var connections sync.WaitGroup
	defer connections.Wait()

	slots := make(chan struct{}, maxConnections)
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

		select {
		case slots <- struct{}{}:
		default:
			slog.WarnContext(ctx, "mysql: connection limit reached",
				"limit", maxConnections)
			if cErr := conn.Close(); cErr != nil {
				slog.WarnContext(ctx, "mysql: close connection", "error", cErr)
			}
			continue
		}
		connections.Go(func() {
			defer func() { <-slots }()
			h.HandleConnection(ctx, conn)
		})
	}
}
