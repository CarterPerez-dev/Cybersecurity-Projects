/*
©AngelaMos | 2026
serve.go

Shared accept loop for the raw TCP honeypots

Every connection is handled in its own goroutine behind a panic guard,
so input that breaks a protocol parser costs that client its session
and nothing else. One address can hold a limited number of connections,
because a client that says something now and then never times out.
Connections are closed when their handler returns or the context ends,
and a failing Accept is retried after a growing delay. Serve returns
once every handler has finished what it was recording.

The context that a handler gets also ends when its client hangs up, so
that the handler stops waiting on behalf of somebody who is gone.
*/

package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	minAcceptDelay = 5 * time.Millisecond
	maxAcceptDelay = time.Second
)

type Handler func(ctx context.Context, conn *Conn)

func ListenAndServe(
	ctx context.Context,
	addr string,
	limits Timeouts,
	logger zerolog.Logger,
	handle Handler,
) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	logger.Info().
		Str("addr", addr).
		Msg("honeypot listening")

	return Serve(ctx, listener, limits, logger, handle)
}

func Serve(
	ctx context.Context,
	listener net.Listener,
	limits Timeouts,
	logger zerolog.Logger,
	handle Handler,
) error {
	var handlers sync.WaitGroup
	defer handlers.Wait()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { _ = listener.Close() })

	open := &addressCount{perIP: make(map[string]int)}
	delay := minAcceptDelay
	for ctx.Err() == nil {
		conn, err := listener.Accept()
		switch {
		case err == nil:
			delay = minAcceptDelay
			ip, _ := types.RemoteAddr(conn)
			if !open.add(ip) {
				_ = conn.Close()
				continue
			}
			handlers.Go(func() {
				defer open.remove(ip)
				serveConn(ctx, NewConn(conn, limits), logger, handle)
			})

		case ctx.Err() != nil:
			return nil

		case errors.Is(err, net.ErrClosed):
			return err

		default:
			logger.Warn().Err(err).
				Dur("retry_in", delay).
				Msg("accept failed")
			sleep(ctx, delay)
			delay = min(2*delay, maxAcceptDelay)
		}
	}

	return nil
}

func serveConn(
	ctx context.Context,
	conn *Conn,
	logger zerolog.Logger,
	handle Handler,
) {
	defer Recover(logger)
	defer func() { _ = conn.Close() }()

	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()

	ctx, conn.hungUp = context.WithCancel(ctx)
	defer conn.hungUp()

	handle(ctx, conn)
}

func Recover(logger zerolog.Logger) {
	if r := recover(); r != nil {
		logger.Error().
			Str("panic", fmt.Sprint(r)).
			Bytes("stack", debug.Stack()).
			Msg("recovered from panic in connection handler")
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

type addressCount struct {
	mu    sync.Mutex
	perIP map[string]int
}

func (a *addressCount) add(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.perIP[ip] == config.DefaultMaxConnections {
		return false
	}
	a.perIP[ip]++
	return true
}

func (a *addressCount) remove(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.perIP[ip]--
	if a.perIP[ip] == 0 {
		delete(a.perIP, ip)
	}
}
